package note

import (
	"errors"
	"io"
	"net/http"

	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// refuseScoped answers 403 for a credential limited to some accounts: an export
// and an import cover every account.
func refuseScoped(w http.ResponseWriter, r *http.Request) bool {
	if _, scoped := estatescope.From(r.Context()); scoped {
		errs.WriteHTTPError(w, errs.Forbidden("exporting and importing claims covers every account, so a credential limited to some accounts cannot"))
		return true
	}
	return false
}

// Export returns every claim a person declared or accepted, as YAML grouped by
// subject. Admin and session only, and not for a credential limited to some accounts.
func (h *Handler) Export(w http.ResponseWriter, r *http.Request) {
	if refuseScoped(w, r) {
		return
	}
	out, err := h.svc.ExportYAML(r.Context())
	if writeInputError(w, err) {
		return
	}
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("export claims failed")
		errs.WriteHTTPError(w, errs.Internal("failed to export claims"))
		return
	}
	w.Header().Set("Content-Type", "application/yaml")
	w.Header().Set("Content-Disposition", `attachment; filename="vulngraph-knowledge.yaml"`)
	if _, err := w.Write(out); err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("write export failed")
	}
}

type importSkipResponse struct {
	SubjectKind string `json:"subject_kind"`
	SubjectID   string `json:"subject_id"`
	Relation    string `json:"relation"`
	Reason      string `json:"reason"`
}

type importResponse struct {
	Created int                  `json:"created"`
	Skipped []importSkipResponse `json:"skipped"`
}

// Import reads an export and queues each claim in it as a proposal for review,
// authored by the signed-in admin, who cannot accept their own import. The body
// is the YAML itself. Admin and session only.
func (h *Handler) Import(w http.ResponseWriter, r *http.Request) {
	if refuseScoped(w, r) {
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxImportBytes+1))
	if err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("the import must be a YAML document of at most 2 MiB"))
		return
	}
	res, err := h.svc.ImportYAML(r.Context(), data, actor(r))
	var invalid InvalidImportError
	if errors.As(err, &invalid) {
		errs.WriteHTTPError(w, errs.InvalidInput("the import is not a valid claims export: "+invalid.Detail))
		return
	}
	if writeInputError(w, err) {
		return
	}
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Msg("import claims failed")
		errs.WriteHTTPError(w, errs.Internal("failed to import claims"))
		return
	}
	out := importResponse{Created: res.Created, Skipped: make([]importSkipResponse, len(res.Skipped))}
	for i, s := range res.Skipped {
		out.Skipped[i] = importSkipResponse(s)
	}
	writeJSON(r.Context(), w, http.StatusOK, out)
}
