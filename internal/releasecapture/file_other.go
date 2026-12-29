//go:build !linux

package releasecapture

import (
	"context"
	"errors"
)

// No unqualified fallback to an ordinary platform path reader.
type FilePort struct{}

func OpenProjectionRoot(string) (*FilePort, error) {
	return nil, errors.New("projection_platform_unqualified")
}

func (*FilePort) Close() error { return errors.New("projection_platform_unqualified") }

func (*FilePort) ReadFrame(context.Context, Role, int) ([]byte, error) {
	return nil, errors.New("projection_platform_unqualified")
}
