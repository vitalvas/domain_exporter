package lookup

import (
	"fmt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"strings"
	"testing"
)

func TestNormalizeDomain(t *testing.T) {
	for _, input := range []string{"https://example.com", "example.com/path", "example.com?x=y", "example.com\r\nother.com", "127.0.0.1", "a..com", "-a.com", "a-.com", "localhost", fmt.Sprintf("%s.com", strings.Repeat("a", 64))} {
		_, err := NormalizeDomain(input)
		require.Error(t, err, input)
	}
	got, err := NormalizeDomain(" EXAMPLE.COM. ")
	require.NoError(t, err)
	assert.Equal(t, "example.com", got)
}
