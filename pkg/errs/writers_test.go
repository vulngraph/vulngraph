package errs

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCode_String(t *testing.T) {
	cases := map[Code]string{
		CodeNotFound: "NOT_FOUND", CodeForbidden: "FORBIDDEN", CodeInvalidInput: "INVALID_INPUT",
		CodeConflict: "CONFLICT", CodeTimeout: "TIMEOUT", CodeInternal: "INTERNAL", CodeUnknown: "UNKNOWN",
		CodeUnprocessable: "UNPROCESSABLE",
	}
	for code, want := range cases {
		require.Equal(t, want, code.String())
	}
}

func decode(t *testing.T, rec *httptest.ResponseRecorder) ErrorResponse {
	t.Helper()
	require.Equal(t, "application/problem+json", rec.Header().Get("Content-Type"))
	var resp ErrorResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	return resp
}

func TestWriteHTTPError_FromTypedError(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteHTTPError(rec, NotFound("widget not found"))

	require.Equal(t, http.StatusNotFound, rec.Code)
	resp := decode(t, rec)
	require.Equal(t, http.StatusNotFound, resp.Status)
	require.Equal(t, "widget not found", resp.Detail)
	require.Equal(t, "/errors/not-found", resp.Type)
	require.Equal(t, "NOT_FOUND", resp.ErrCode)
}

func TestWriteHTTPError_Timeout(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteHTTPError(rec, Timeout("graph query timed out"))

	require.Equal(t, http.StatusGatewayTimeout, rec.Code)
	resp := decode(t, rec)
	require.Equal(t, "graph query timed out", resp.Detail)
	require.Equal(t, "/errors/timeout", resp.Type)
	require.Equal(t, "TIMEOUT", resp.ErrCode)
}

func TestWriteHTTPError_Unprocessable(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteHTTPError(rec, Unprocessable("query exceeded a resource limit"))

	require.Equal(t, http.StatusUnprocessableEntity, rec.Code)
	resp := decode(t, rec)
	require.Equal(t, "query exceeded a resource limit", resp.Detail)
	require.Equal(t, "/errors/unprocessable", resp.Type)
	require.Equal(t, "Unprocessable Content", resp.Title)
	require.Equal(t, "UNPROCESSABLE", resp.ErrCode)
}

func TestWriteHTTPError_FromPlainError(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteHTTPError(rec, context.Canceled)

	require.Equal(t, http.StatusInternalServerError, rec.Code)
	require.Equal(t, http.StatusInternalServerError, decode(t, rec).Status)
}

func TestWriteHTTPErrorMsg(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteHTTPErrorMsg(rec, "bad thing", http.StatusBadRequest)

	require.Equal(t, http.StatusBadRequest, rec.Code)
	resp := decode(t, rec)
	require.Equal(t, "bad thing", resp.Detail)
	require.Equal(t, "/errors/bad-request", resp.Type)
}

func TestWriteHTTPErrorCtx(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteHTTPErrorCtx(context.Background(), rec, "nope", http.StatusForbidden)

	require.Equal(t, http.StatusForbidden, rec.Code)
	require.Equal(t, "/errors/forbidden", decode(t, rec).Type)
}

func TestWriteHTTPValidationError(t *testing.T) {
	ve := &ValidationErrors{}
	ve.AddViolation("email", "must be valid")
	ve.AddViolation("role", "unknown role")

	rec := httptest.NewRecorder()
	WriteHTTPValidationError(context.Background(), rec, ve)

	require.Equal(t, http.StatusBadRequest, rec.Code)
	resp := decode(t, rec)
	require.NotNil(t, resp.ValidationErrors)
	require.Len(t, resp.Violations, 2)
	require.Equal(t, "email", resp.Violations[0].Field)
}

func TestWriteHTTPRateLimitError(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteHTTPRateLimitError(context.Background(), rec, 42)

	require.Equal(t, http.StatusTooManyRequests, rec.Code)
	resp := decode(t, rec)
	require.Equal(t, 42, resp.RetryAfter)
	require.Equal(t, "/errors/rate-limited", resp.Type)
}

func TestWriteHTTPErrorViolations(t *testing.T) {
	rec := httptest.NewRecorder()
	ve := &ValidationErrors{}
	ve.AddViolation("query", "line 1 col 10: unknown label")
	WriteHTTPErrorViolations(rec, InvalidInput("Binder exception: table Assett does not exist"), ve)

	require.Equal(t, http.StatusBadRequest, rec.Code)
	resp := decode(t, rec)
	require.Equal(t, "Binder exception: table Assett does not exist", resp.Detail)
	require.Equal(t, "INVALID_INPUT", resp.ErrCode)
	require.NotNil(t, resp.ValidationErrors)
	require.Equal(t, []FieldViolation{{Field: "query", Description: "line 1 col 10: unknown label"}}, resp.Violations)

	rec = httptest.NewRecorder()
	WriteHTTPErrorViolations(rec, InvalidInput("x"), nil)
	require.NotContains(t, rec.Body.String(), "violations")
}

func TestWriteHTTPMethodNotAllowed(t *testing.T) {
	rec := httptest.NewRecorder()
	WriteHTTPMethodNotAllowed(context.Background(), rec, []string{"POST", "DELETE"})

	require.Equal(t, http.StatusMethodNotAllowed, rec.Code)
	require.Equal(t, "POST, DELETE", rec.Header().Get("Allow"))
	resp := decode(t, rec)
	require.Equal(t, "/errors/method-not-allowed", resp.Type)
	require.Equal(t, "Method Not Allowed", resp.Title)
	require.Equal(t, "METHOD_NOT_ALLOWED", resp.ErrCode)
}
