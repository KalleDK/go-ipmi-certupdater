package cmd

import (
	"fmt"
	"log"
	"os"

	certupdater "github.com/KalleDK/go-ipmi-certupdater/certupdater"
	"github.com/spf13/cobra"
)

// rootCmd represents the base command when called without any subcommands
var rootCmd = &cobra.Command{
	Use:   "go-amt-certupdater",
	Short: "A brief description of your application",
	Long: `A longer description that spans multiple lines and likely contains
examples and usage of using your application. For example:

Cobra is a CLI library for Go that empowers applications.
This application is a tool to generate the needed files
to quickly create a Cobra application.`,
	// Uncomment the following line if your bare application
	// has an action associated with it:
	Run: func(cmd *cobra.Command, args []string) {
		private_key_path := os.Getenv("LEGO_CERT_KEY_PATH")
		cert_path := os.Getenv("LEGO_CERT_PATH")
		domain := os.Getenv("LEGO_CERT_DOMAIN")

		fmt.Println("Using private key path:", private_key_path)
		fmt.Println("Using certificate path:", cert_path)
		fmt.Println("Using domain:", domain)
		fmt.Println("Using config file:", cfgFile)

		config, err := certupdater.LoadConfig(cfgFile)
		if err != nil {
			fmt.Println("Error loading config:", err)
			return
		}

		new_cert, err := certupdater.LoadCertificate(cert_path)
		if err != nil {
			log.Panicf("Error loading new certificate: %v", err)
		}

		client := certupdater.NewClient(config.Host, config.Username, config.Password, insecure)

		cert, err := client.GetCertificate(1)
		if err != nil {
			log.Panicf("Error getting current certificate: %v", err)
		}

		if cert.Certificate.Equal(new_cert) {
			fmt.Println("Certificate is the same, no need to update.")
			return
		}

		fmt.Println("Current certificate is different from the new one, updating...")

		err = client.UploadCert(cert_path, private_key_path)
		if err != nil {
			log.Panicf("Error uploading certificate: %v", err)
		}

		err = client.ResetIPMI()
		if err != nil {
			log.Panicf("Error resetting IPMI: %v", err)
		}

		fmt.Println("Certificate uploaded and IPMI reset successfully.")
	},
}

// Execute adds all child commands to the root command and sets flags appropriately.
// This is called by main.main(). It only needs to happen once to the rootCmd.
func Execute() {
	err := rootCmd.Execute()
	if err != nil {
		os.Exit(1)
	}
}

var cfgFile string
var insecure bool

func init() {
	rootCmd.PersistentFlags().StringVarP(&cfgFile, "config", "c", "config.yml", "config file")
	rootCmd.PersistentFlags().BoolVarP(&insecure, "insecure", "i", false, "Allow insecure connections")
}
