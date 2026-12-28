package aggregate

import (
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
)

const (
	maxSteps  = 8
	maxCaches = 24
	// Runs of the same branch, of which the page shows a few and looks through the rest for the last that passed.
	maxRecent = 20
)

var runID = regexp.MustCompile(`^run_[0-9a-f-]{36}$`)

type runDocument struct {
	Repository place  `json:"repository"`
	Ref        string `json:"ref"`
	Pr         *int64 `json:"pr"`
	Jobs       []struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		State    string `json:"state"`
		Terminal bool   `json:"terminal"`
		Attempt  string `json:"attempt"`
		Failure  *struct {
			Test string `json:"test"`
		} `json:"failure"`
	} `json:"jobs"`
}

type runDetails struct {
	Pipeline  Raw           `json:"pipeline"`
	Artifacts Raw           `json:"artifacts"`
	Steps     []attemptPart `json:"steps"`
	Caches    []attemptPart `json:"caches"`
	Recent    Raw           `json:"recent"`
	// Absent when nothing failed, or when the run has no branch to compare with.
	Passed *Raw `json:"passed"`
	// Absent when no failed test is named.
	Flaky *Raw `json:"flaky"`
}

type attemptPart struct {
	Job     string `json:"job"`
	Name    string `json:"name"`
	Attempt string `json:"attempt"`
	Part    Raw    `json:"part"`
}

// Run answers with everything the run page shows beside the run itself.
func (s *Server) Run(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.answer(w, r, func(read *reader) (any, *Fault) {
		if !runID.MatchString(id) {
			return nil, &Fault{http.StatusNotFound, "not_found", "There is no such run."}
		}
		return read.run(id)
	})
}

func (r *reader) run(id string) (any, *Fault) {
	run, fault := get[runDocument](r, "/api/v1/runs/"+id)
	if fault != nil {
		return nil, fault
	}
	var out runDetails
	failed, named := false, false
	for _, job := range run.Jobs {
		if !job.Terminal || job.Attempt == "" {
			continue
		}
		settled := attemptPart{Job: job.ID, Name: job.Name, Attempt: job.Attempt}
		switch job.State {
		case "failed", "timed_out", "infra_failed":
			failed = true
			named = named || job.Failure != nil && job.Failure.Test != ""
			// Those are open when the page comes; the steps of the others are read when somebody opens them.
			if len(out.Steps) < maxSteps {
				out.Steps = append(out.Steps, settled)
			}
		}
		if len(out.Caches) < maxCaches {
			out.Caches = append(out.Caches, settled)
		}
	}
	repository := "/api/v1/tenants/" + segment(run.Repository.Tenant) + "/repos/" + segment(run.Repository.Name)
	slug := url.QueryEscape(run.Repository.Tenant + "/" + run.Repository.Name)

	var group sync.WaitGroup
	group.Go(func() { out.Pipeline = r.raw("/api/v1/runs/" + id + "/pipeline") })
	group.Go(func() { out.Artifacts = r.raw("/api/v1/runs/" + id + "/artifacts") })
	group.Go(func() {
		var of string
		switch {
		case run.Pr != nil:
			of = fmt.Sprintf("&pr=%d", *run.Pr)
		case run.Ref != "":
			of = "&ref=" + url.QueryEscape(run.Ref)
		}
		out.Recent = r.raw(fmt.Sprintf("%s/runs?include=jobs&limit=%d%s", repository, maxRecent, of))
	})
	if branch, ok := strings.CutPrefix(run.Ref, "refs/heads/"); ok && failed {
		out.Passed = &Raw{}
		group.Go(func() {
			*out.Passed = r.raw(fmt.Sprintf("/api/v1/runs?repository=%s&branch=%s&state=passed&limit=%d", slug, url.QueryEscape(branch), maxRecent))
		})
	}
	if named {
		out.Flaky = &Raw{}
		group.Go(func() { *out.Flaky = r.raw(repository + "/flakes?limit=200") })
	}
	for _, list := range []struct {
		parts []attemptPart
		path  string
	}{{out.Steps, "/steps"}, {out.Caches, "/summary"}} {
		for i := range list.parts {
			each := &list.parts[i]
			group.Go(func() { each.Part = r.raw("/api/v1/attempts/" + segment(each.Attempt) + list.path) })
		}
	}
	group.Wait()
	return out, nil
}
