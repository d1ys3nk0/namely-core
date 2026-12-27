//go:build !darwin

package namely

import (
	"context"
	"fmt"
	"net"
)

var gatewayHardwareAddress = func(context.Context, string) (net.HardwareAddr, error) {
	return nil, fmt.Errorf("gateway identity unsupported on this platform")
}
