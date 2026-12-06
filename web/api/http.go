package api

import (
	"net/http"
	"sync"

	"github.com/bbockelm/golang-auditd/web/internal/respond"
)

// Prefix is where the API is served.
const Prefix = "/api/v1/"

// Handler serves GET /api/v1/<endpoint> for every endpoint and GET /api/v1/openapi.json. The
// caller authenticates and authorizes before it.
func Handler(r *Runner) http.Handler {
	mux := http.NewServeMux()
	for i := range Endpoints {
		e := &Endpoints[i]
		mux.HandleFunc("GET "+Prefix+e.Name, func(w http.ResponseWriter, req *http.Request) {
			res, err := r.Run(req.Context(), e, req.URL.Query(), "api")
			if err != nil {
				WriteError(w, StatusOf(err), err.Error())
				return
			}
			WriteJSON(w, http.StatusOK, res)
		})
	}
	mux.HandleFunc("GET "+Prefix+"openapi.json", func(w http.ResponseWriter, _ *http.Request) {
		doc, err := openAPIDocument()
		if err != nil {
			WriteError(w, http.StatusInternalServerError, err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(doc)
	})
	mux.HandleFunc(Prefix, func(w http.ResponseWriter, _ *http.Request) {
		WriteError(w, http.StatusNotFound, "no such endpoint; see "+Prefix+"openapi.json")
	})
	return mux
}

// WriteJSON writes v as JSON, never cached: every answer here is audit data.
func WriteJSON(w http.ResponseWriter, status int, v any) { respond.JSON(w, status, v) }

// WriteError writes {"error": msg}.
func WriteError(w http.ResponseWriter, status int, msg string) { respond.Error(w, status, msg) }

var openAPIOnce = sync.OnceValues(buildOpenAPI)

func openAPIDocument() ([]byte, error) { return openAPIOnce() }
