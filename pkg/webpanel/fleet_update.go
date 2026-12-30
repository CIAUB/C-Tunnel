package webpanel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"ctunnel/pkg/fleetupdate"
)

const (
	maxFleetUploadBytes int64 = 250 << 20
	maxFleetUploadFiles       = 4
	maxFleetFieldBytes  int64 = 64 << 10
)

func (s *Server) fleetManager() *fleetupdate.Manager {
	if s.fleet == nil {
		s.fleet = fleetupdate.NewManager(s.storeDir)
	}
	return s.fleet
}

func (s *Server) handleFleetUpdatePeers(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	snap, err := s.fleetManager().Peers(ctx)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleFleetUpdatePolicy(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Disabled *bool `json:"disabled"`
	}
	if err := decodeJSON(r, &req); err != nil || req.Disabled == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "disabled boolean is required"})
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	st, err := s.store()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	st.FleetUpdateDisabled = *req.Disabled
	if err := st.Save(); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                    true,
		"fleet_update_disabled": st.FleetUpdateDisabled,
	})
}

func (s *Server) handleFleetUpdateStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.fleetManager().Status())
}

func (s *Server) handleFleetUpdateCancel(w http.ResponseWriter, _ *http.Request) {
	cancelled := s.fleetManager().Cancel()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cancelled": cancelled})
}

func (s *Server) handleFleetUpdateStart(w http.ResponseWriter, r *http.Request) {
	ct := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	var req fleetupdate.StartRequest
	var confirm bool
	var err error

	switch ct {
	case "application/json":
		req, confirm, err = parseFleetJSONRequest(w, r)
	case "multipart/form-data":
		req, confirm, err = s.parseFleetMultipartRequest(r)
	default:
		writeJSON(w, http.StatusUnsupportedMediaType, map[string]string{"error": "application/json or multipart/form-data is required"})
		return
	}
	if err != nil {
		if req.JobTempDir != "" {
			_ = os.RemoveAll(req.JobTempDir)
		}
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"error": "upload exceeds maximum allowed size"})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	if !confirm {
		if req.JobTempDir != "" {
			_ = os.RemoveAll(req.JobTempDir)
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "explicit confirm=true is required"})
		return
	}

	status, err := s.fleetManager().Start(context.Background(), req)
	if err != nil {
		if req.JobTempDir != "" {
			_ = os.RemoveAll(req.JobTempDir)
		}
		if errors.Is(err, fleetupdate.ErrJobRunning) {
			writeJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusAccepted, status)
}

func parseFleetJSONRequest(w http.ResponseWriter, r *http.Request) (fleetupdate.StartRequest, bool, error) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	var body struct {
		Mode        string   `json:"mode"`
		Version     string   `json:"version"`
		Delivery    string   `json:"delivery"`
		Peers       []string `json:"peers"`
		IncludeSelf bool     `json:"include_self"`
		Confirm     bool     `json:"confirm"`
	}
	if err := decodeJSON(r, &body); err != nil {
		return fleetupdate.StartRequest{}, false, err
	}
	mode := strings.ToLower(strings.TrimSpace(body.Mode))
	if mode == "" {
		mode = "github"
	}
	if mode != "github" {
		return fleetupdate.StartRequest{}, false, errors.New("JSON start requests only support mode=\"github\"; use multipart/form-data for uploads")
	}
	return fleetupdate.StartRequest{
		Mode:        mode,
		Version:     body.Version,
		Delivery:    body.Delivery,
		PeerNames:   body.Peers,
		IncludeSelf: body.IncludeSelf,
	}, body.Confirm, nil
}

func parsePeerField(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if strings.HasPrefix(raw, "[") {
		var list []string
		if err := json.Unmarshal([]byte(raw), &list); err != nil {
			return nil, errors.New("invalid peers JSON array")
		}
		return list, nil
	}
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if t := strings.TrimSpace(part); t != "" {
			out = append(out, t)
		}
	}
	return out, nil
}

func parseBoolField(raw string) (bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false, nil
	}
	return strconv.ParseBool(raw)
}

func (s *Server) parseFleetMultipartRequest(r *http.Request) (fleetupdate.StartRequest, bool, error) {
	mr, err := r.MultipartReader()
	if err != nil {
		return fleetupdate.StartRequest{}, false, errors.New("invalid multipart/form-data request")
	}
	stagingRoot := s.fleetManager().StagingRoot
	if stagingRoot == "" {
		stagingRoot = fleetupdate.DefaultStagingRoot
	}
	if err := os.MkdirAll(stagingRoot, 0o700); err != nil {
		return fleetupdate.StartRequest{}, false, fmt.Errorf("create staging dir: %w", err)
	}
	jobDir, err := os.MkdirTemp(stagingRoot, "upload-*")
	if err != nil {
		return fleetupdate.StartRequest{}, false, fmt.Errorf("create upload dir: %w", err)
	}
	_ = os.Chmod(jobDir, 0o700)

	req := fleetupdate.StartRequest{
		Mode:       "upload",
		Delivery:   "relay",
		JobTempDir: jobDir,
	}
	var confirm bool
	buf := make([]byte, fleetupdate.StreamChunkSize)
	fileCount := 0

	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return req, false, err
		}
		formName := part.FormName()
		if part.FileName() != "" {
			fileCount++
			if fileCount > maxFleetUploadFiles {
				_ = part.Close()
				return req, false, fmt.Errorf("at most %d bundle files may be uploaded", maxFleetUploadFiles)
			}
			tmpPath := filepath.Join(jobDir, fmt.Sprintf("bundle-%d.tar.gz", fileCount))
			f, ferr := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if ferr != nil {
				_ = part.Close()
				return req, false, ferr
			}
			hasher := sha256.New()
			n, cerr := io.CopyBuffer(io.MultiWriter(f, hasher), io.LimitReader(part, fleetupdate.MaxCompressedSize+1), buf)
			_ = part.Close()
			syncErr := f.Sync()
			closeErr := f.Close()
			if cerr != nil {
				return req, false, cerr
			}
			if n <= 0 {
				return req, false, errors.New("uploaded bundle file is empty")
			}
			if n > fleetupdate.MaxCompressedSize {
				return req, false, fleetupdate.ErrArchiveTooLarge
			}
			if syncErr != nil {
				return req, false, syncErr
			}
			if closeErr != nil {
				return req, false, closeErr
			}
			req.Uploads = append(req.Uploads, fleetupdate.UploadedBundle{
				Path:   tmpPath,
				SHA256: hex.EncodeToString(hasher.Sum(nil)),
				Size:   n,
			})
			continue
		}

		raw, rerr := io.ReadAll(io.LimitReader(part, maxFleetFieldBytes+1))
		_ = part.Close()
		if rerr != nil {
			return req, false, rerr
		}
		if int64(len(raw)) > maxFleetFieldBytes {
			return req, false, errors.New("form field exceeds size limit")
		}
		val := strings.TrimSpace(string(raw))
		switch formName {
		case "peers":
			list, perr := parsePeerField(val)
			if perr != nil {
				return req, false, perr
			}
			req.PeerNames = append(req.PeerNames, list...)
		case "include_self":
			b, berr := parseBoolField(val)
			if berr != nil {
				return req, false, errors.New("invalid include_self value")
			}
			req.IncludeSelf = b
		case "confirm":
			b, berr := parseBoolField(val)
			if berr != nil {
				return req, false, errors.New("invalid confirm value")
			}
			confirm = b
		case "mode":
			if val != "" && !strings.EqualFold(val, "upload") {
				return req, false, errors.New("multipart start requests only support mode=\"upload\"")
			}
		default:
			return req, false, fmt.Errorf("unexpected form field %q", formName)
		}
	}
	if len(req.Uploads) == 0 {
		return req, false, errors.New("no .tar.gz bundle file uploaded")
	}
	return req, confirm, nil
}
