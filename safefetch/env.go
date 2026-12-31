package safefetch

import (
	"fmt"
	"os"
	"strings"
)

// Environment variables read by WithEnv. Lists are separated by commas.
const (
	EnvDeniedAddrs  = "SAFEFETCH_DENIED_ADDRS"
	EnvAllowedHosts = "SAFEFETCH_ALLOWED_HOSTS"
	EnvAllowedAddrs = "SAFEFETCH_ALLOWED_ADDRS"
)

// WithEnv adds the deployment's own settings to cfg.
//
// SAFEFETCH_DENIED_ADDRS is required: the deployment's own public addresses, or
// "none". Without it nobody would notice that they are missing, so the error
// names it, and a service should refuse to start.
func WithEnv(cfg Config) (Config, error) {
	denied := strings.TrimSpace(os.Getenv(EnvDeniedAddrs))
	if denied == "" {
		return cfg, fmt.Errorf(`safefetch: %s is required: this deployment's own public addresses, or "none"`, EnvDeniedAddrs)
	}
	if denied != "none" {
		cfg.DeniedAddrs = append(list(denied), cfg.DeniedAddrs...)
	}
	cfg.AllowedHosts = append(list(os.Getenv(EnvAllowedHosts)), cfg.AllowedHosts...)
	cfg.AllowedAddrs = append(list(os.Getenv(EnvAllowedAddrs)), cfg.AllowedAddrs...)
	return cfg, nil
}

// NewFromEnv is New(WithEnv(cfg)).
func NewFromEnv(cfg Config) (*Client, error) {
	cfg, err := WithEnv(cfg)
	if err != nil {
		return nil, err
	}
	return New(cfg)
}

func list(value string) []string {
	var out []string
	for _, entry := range strings.Split(value, ",") {
		if entry = strings.TrimSpace(entry); entry != "" {
			out = append(out, entry)
		}
	}
	return out
}
