package certupdater

import (
	"os"

	"gopkg.in/yaml.v2"
)

type Config struct {
	Host          string
	Username      string
	Password      string
	AllowInsecure bool `yaml:"allow_insecure"`
}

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
