package provider

import (
	"context"
	"errors"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/aws/smithy-go"
	"github.com/caddyserver/caddy/v2"

	"github.com/contember/posel/core"
)

func init() { caddy.RegisterModule(AWS{}) }

// AWS reads `aws-sm://name` from Secrets Manager with the role Posel itself runs under.
type AWS struct {
	Region string `json:"region"`
	// Endpoint replaces the service's address, for tests.
	Endpoint string `json:"endpoint,omitempty"`

	client *secretsmanager.Client
}

func (AWS) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{ID: "posel.secrets.aws_secrets_manager", New: func() caddy.Module { return new(AWS) }}
}

func (a *AWS) Provision(ctx caddy.Context) error {
	cfg, err := config.LoadDefaultConfig(ctx, config.WithRegion(a.Region))
	if err != nil {
		return err
	}
	a.client = secretsmanager.NewFromConfig(cfg, func(o *secretsmanager.Options) {
		if a.Endpoint != "" {
			o.BaseEndpoint = aws.String(a.Endpoint)
		}
	})
	return nil
}

func (a *AWS) Fetch(ctx context.Context, name string) ([]byte, error) {
	out, err := a.client.GetSecretValue(ctx, &secretsmanager.GetSecretValueInput{SecretId: aws.String(name)})
	var api smithy.APIError
	if errors.As(err, &api) {
		switch api.ErrorCode() {
		case "ResourceNotFoundException", "AccessDeniedException", "InvalidRequestException", "DecryptionFailure":
			return nil, core.ErrSecretGone
		}
	}
	if err != nil {
		return nil, err
	}
	if out.SecretString != nil {
		return []byte(*out.SecretString), nil
	}
	return out.SecretBinary, nil
}

var _ core.SecretProvider = (*AWS)(nil)
