//go:build !with_utls

package tls

import (
	"context"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

func newMASQUEUTLSClient(_ context.Context, _ logger.ContextLogger, _ Config, _ clientHelloOptions, _ string, _ bool) (Config, error) {
	return nil, E.New(`uTLS is not included in this build, rebuild with -tags with_utls`)
}
