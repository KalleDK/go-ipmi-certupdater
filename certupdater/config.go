// Package certupdater provides a Redfish/IPMI client for querying and
// uploading TLS certificates to BMC devices, as well as helpers for
// loading local certificate files and configuration.
package certupdater

import (
	"os"

	"gopkg.in/yaml.v2"
)

// Config holds the connection parameters for a single BMC target.
type Config struct {
	Host          string
	Username      string
	Password      string
	AllowInsecure bool `yaml:"allow_insecure"`
}

// LoadConfig reads and parses a YAML configuration file at path and
// returns the resulting Config. It returns an error if the file cannot
// be read or if the YAML is malformed.
func LoadConfig(path string) (Config, error) {
	raw_config, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}

	var config Config
	err = yaml.Unmarshal(raw_config, &config)
	if err != nil {
		return Config{}, err
	}

	return config, nil
}
