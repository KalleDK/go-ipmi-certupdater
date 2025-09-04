package certupdater

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Client struct {
	http_client *http.Client
	username    string
	password    string
	base_url    string
	token       string
}

type LoginReq struct {
	UserName string `json:"UserName"`
	Password string `json:"Password"`
}

type SSLCertInfo struct {
	ValidFrom time.Time
	ExpireAt  time.Time
}

func (c *SSLCertInfo) UnmarshalJSON(data []byte) error {
	var raw struct {
		ValidFrom string `json:"VaildFrom"` //nolint:structtag
		GoodTHRU  string `json:"GoodTHRU"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}

	const timeFormat = "Jan 2 15:04:05 2006 MST"

	valid_from, err := time.Parse(timeFormat, raw.ValidFrom)
	if err != nil {
		return fmt.Errorf("failed to parse ValidFrom: %w", err)
	}

	good_thru, err := time.Parse(timeFormat, raw.GoodTHRU)
	if err != nil {
		return fmt.Errorf("failed to parse GoodTHRU: %w", err)
	}

	c.ValidFrom = valid_from
	c.ExpireAt = good_thru

	return nil

}

type SessionList struct {
	Members []int
}

func (s *SessionList) UnmarshalJSON(data []byte) error {

	var raw struct {
		Members []struct {
			Oid string `json:"@odata.id"`
		} `json:"Members"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}

	s.Members = make([]int, len(raw.Members))
	for i, m := range raw.Members {
		n, err := strconv.Atoi(m.Oid[strings.LastIndex(m.Oid, "/")+1:])
		if err != nil {
			return fmt.Errorf("failed to parse session ID from %s: %w", m.Oid, err)
		}
		s.Members[i] = n
	}

	return nil
}

type Session struct {
	Id          int
	Username    string
	Name        string
	Description string
}

func (s *Session) UnmarshalJSON(data []byte) error {
	var raw struct {
		Id          string `json:"Id"`
		UserName    string `json:"UserName"`
		Name        string `json:"Name"`
		Description string `json:"Description"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}

	id, err := strconv.Atoi(raw.Id)
	if err != nil {
		return fmt.Errorf("failed to parse session ID: %w", err)
	}
	s.Id = id
	s.Username = raw.UserName
	s.Name = raw.Name
	s.Description = raw.Description
	return nil
}

func NewClient(host string, username string, password string, allowInsecure bool) Client {
	var transport *http.Transport
	if allowInsecure {
		transport = &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		}
	}
	return Client{
		http_client: &http.Client{Transport: transport},
		username:    username,
		password:    password,
		base_url:    fmt.Sprintf("https://%s/redfish/v1", host),
		token:       "",
	}
}

func (c *Client) login() error {
	payload, err := json.Marshal(LoginReq{
		UserName: c.username,
		Password: c.password,
	})
	if err != nil {
		return err
	}

	resp, err := c.http_client.Post(c.base_url+"/SessionService/Sessions", "application/json", bytes.NewBuffer(payload))
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("failed to login: %s", resp.Status)
	}

	c.token = resp.Header.Get("x-auth-token")
	if c.token == "" {
		return fmt.Errorf("no auth token received")
	}

	fmt.Print("Login successful\n")
	return nil
}

func (c *Client) setAuth(header http.Header) error {
	if c.token == "" {
		if err := c.login(); err != nil {
			return err
		}
	}
	header.Set("x-auth-token", c.token)
	return nil
}

func (c *Client) Do(req *http.Request, response any) error {

	if err := c.setAuth(req.Header); err != nil {
		return err
	}

	resp, err := c.http_client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("failed to %s %s: %s", req.Method, req.RequestURI, resp.Status)
	}

	if err := json.NewDecoder(resp.Body).Decode(&response); err != nil {
		return err
	}

	return nil
}

func (c *Client) Get(path string, response any) error {

	req, err := http.NewRequest("GET", c.base_url+path, nil)
	if err != nil {
		return err
	}

	return c.Do(req, response)

}

func (c *Client) PostJSON(path string, body any, response any) error {

	payload, err := func() (io.Reader, error) {
		if body == nil {
			return nil, nil
		}
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		return bytes.NewBuffer(b), nil
	}()
	if err != nil {
		return err
	}

	req, err := http.NewRequest("POST", c.base_url+path, payload)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	return c.Do(req, response)

}

type FileContent struct {
	Name string
	Type string
	Data []byte
}

func (c *Client) PostFile(path string, response any, files ...FileContent) error {

	var (
		payload = new(bytes.Buffer)
		w       = multipart.NewWriter(payload)
	)

	for _, f := range files {

		part, err := w.CreateFormFile(f.Type, filepath.Base(f.Name))
		if err != nil {
			return err
		}

		_, err = part.Write(f.Data)
		if err != nil {
			return err
		}
	}

	err := w.Close()
	if err != nil {
		return err
	}

	req, err := http.NewRequest("POST", c.base_url+path, payload)
	if err != nil {
		return err
	}

	req.Header.Set("Content-Type", w.FormDataContentType())

	return c.Do(req, response)

}

func (c *Client) GetCertInfo() (SSLCertInfo, error) {
	var resp SSLCertInfo
	if err := c.Get("/UpdateService/SSLCert", &resp); err != nil {
		return SSLCertInfo{}, err
	}
	return resp, nil
}

func (c *Client) GetSessions() (SessionList, error) {
	var resp SessionList
	if err := c.Get("/SessionService/Sessions", &resp); err != nil {
		return SessionList{}, err
	}
	return resp, nil
}

func (c *Client) GetSession(id int) (Session, error) {
	var resp Session
	if err := c.Get(fmt.Sprintf("/SessionService/Sessions/%d", id), &resp); err != nil {
		return Session{}, err
	}
	return resp, nil
}

func (c *Client) ResetIPMI() error {
	var resp struct {
		Success struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"success"`
	}
	if err := c.PostJSON("/Managers/1/Actions/Manager.Reset", nil, &resp); err != nil {
		return err
	}

	return nil
}

func readFileContent(path string, mime string) (FileContent, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return FileContent{}, fmt.Errorf("failed to read file %s: %w", path, err)
	}

	return FileContent{
		Name: path,
		Type: mime,
		Data: data,
	}, nil
}

func (c *Client) UploadCert(certFilepath string, keyFilepath string) error {
	certFile, err := readFileContent(certFilepath, "cert_file")
	if err != nil {
		return fmt.Errorf("failed to read cert file: %w", err)
	}

	keyFile, err := readFileContent(keyFilepath, "key_file")
	if err != nil {
		return fmt.Errorf("failed to read key file: %w", err)
	}

	var resp struct {
		Success struct {
			Code     string `json:"code"`
			Message  string `json:"Message"`
			Extended []struct {
				MessageId         string   `json:"MessageId"`
				Severity          string   `json:"Severity"`
				Resolution        string   `json:"Resolution"`
				Message           string   `json:"Message"`
				MessageArgs       []string `json:"MessageArgs"`
				RelatedProperties []string `json:"RelatedProperties"`
			} `json:"@Message.ExtendedInfo"`
		} `json:"Success"`
	}

	if err := c.PostFile("/UpdateService/SSLCert/Actions/SSLCert.Upload", &resp, certFile, keyFile); err != nil {
		return fmt.Errorf("failed to upload cert and key: %w", err)
	}

	return nil
}

type CertificateInfo struct {
	ID             string
	Certificate    *x509.Certificate
	ValidNotBefore time.Time
	ValidNotAfter  time.Time
	Subject        struct {
		CommonName string
	}
	Issuer struct {
		CommonName   string
		Organization string
		Country      string
	}
	KeyUsage []string
}

func (c *CertificateInfo) UnmarshalJSON(data []byte) error {
	var raw struct {
		ID                string
		CertificateString string
		CertificateType   string
		ValidNotBefore    time.Time
		ValidNotAfter     time.Time
		Subject           struct {
			CommonName string
		}
		Issuer struct {
			CommonName   string
			Organization string
			Country      string
		}
		KeyUsage []string
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}

	block, _ := pem.Decode([]byte(raw.CertificateString))
	if block == nil {
		return fmt.Errorf("failed to decode PEM block")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("failed to parse certificate: %w", err)
	}

	c.ID = raw.ID
	c.Certificate = cert
	c.ValidNotBefore = raw.ValidNotBefore
	c.ValidNotAfter = raw.ValidNotAfter
	c.Subject.CommonName = raw.Subject.CommonName
	c.Issuer.CommonName = raw.Issuer.CommonName
	c.Issuer.Organization = raw.Issuer.Organization
	c.Issuer.Country = raw.Issuer.Country
	c.KeyUsage = raw.KeyUsage

	return nil
}

func (c *Client) GetCertificate(id int) (CertificateInfo, error) {
	var resp CertificateInfo
	if err := c.Get(fmt.Sprintf("/Managers/1/NetworkProtocol/HTTPS/Certificates/%d", id), &resp); err != nil {
		return CertificateInfo{}, err
	}
	return resp, nil
}
