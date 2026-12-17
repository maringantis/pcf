package sbi

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

func newCallbackTestContext(body string) (*httptest.ResponseRecorder, *gin.Context) {
	gin.SetMode(gin.TestMode)
	response := httptest.NewRecorder()
	ctx, _ := gin.CreateTestContext(response)
	ctx.Request = httptest.NewRequest(http.MethodPost, "/n1n2failure", bytes.NewBufferString(body))
	return response, ctx
}

func TestHTTPN1N2TransferFailureNotifyAcceptsValidBody(t *testing.T) {
	server := &Server{}
	response, ctx := newCallbackTestContext(
		`{"cause":"UE_NOT_RESPONDING","n1n2MsgDataUri":"https://amf.example.com/n1n2-messages/1"}`)

	server.HTTPN1N2TransferFailureNotify(ctx)
	// c.Status alone only records the code on gin's writer; the real router flushes it to the
	// ResponseWriter after all handlers return, via WriteHeaderNow, which calling the handler
	// directly here bypasses - so do it explicitly, same as gin's own request-end behavior.
	ctx.Writer.WriteHeaderNow()

	require.Equal(t, http.StatusNoContent, response.Code)
}

func TestHTTPN1N2TransferFailureNotifyRejectsMalformedBody(t *testing.T) {
	server := &Server{}
	response, ctx := newCallbackTestContext(`not json`)

	server.HTTPN1N2TransferFailureNotify(ctx)

	require.Equal(t, http.StatusBadRequest, response.Code)
}
