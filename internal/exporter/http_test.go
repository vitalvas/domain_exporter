package exporter

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestHandler(t *testing.T) {
	t.Run("probe without target returns 400", func(t *testing.T) {
		h := Handler(nil, time.Second, time.Hour)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/probe?", nil))
		assert.Equal(t, http.StatusBadRequest, rec.Code)
	})

	t.Run("metrics route absent when no domains configured", func(t *testing.T) {
		h := Handler(nil, time.Second, time.Hour)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		assert.Equal(t, http.StatusNotFound, rec.Code)
	})

}
