package aggregate

import (
	"net/http"
	"regexp"
	"slices"
	"sync"
)

const (
	maxFailures = 8
	maxCaches   = 24
)

var (
	runID = regexp.MustCompile(`^run_[0-9a-f-]{36}$`)
	sha   = regexp.MustCompile(`^[0-9a-f]{7,64}$`)
)

type runDocument struct {
	Repo string
	Sha  string
	Jobs []struct {
		ID       string
		Name     string
		State    string
		Terminal bool
		Attempt  string
	}
}

type runDetails struct {
	Origin    Part         `json:"origin"`
	Source    Part         `json:"source"`
	Pipeline  Part         `json:"pipeline"`
	Artifacts Part         `json:"artifacts"`
	Failures  []jobFailure `json:"failures"`
	Caches    []jobCaches  `json:"caches"`
	Omitted   int          `json:"omitted"`
}

type settledJob struct {
	Job     string `json:"job"`
	Name    string `json:"name"`
	Attempt string `json:"attempt"`
}

type jobFailure struct {
	settledJob
	Failure Part `json:"failure"`
}

type jobCaches struct {
	settledJob
	Caches Part `json:"caches"`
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
	run, fault := decode[runDocument](r, "/api/v1/runs/"+id)
	if fault != nil {
		return nil, fault
	}
	out := runDetails{Failures: []jobFailure{}, Caches: []jobCaches{}}
	for _, job := range run.Jobs {
		if !job.Terminal || job.Attempt == "" {
			continue
		}
		settled := settledJob{job.ID, job.Name, job.Attempt}
		if slices.Contains([]string{"failed", "timed_out", "infra_failed"}, job.State) {
			if len(out.Failures) < maxFailures {
				out.Failures = append(out.Failures, jobFailure{settledJob: settled})
			} else {
				out.Omitted++
			}
		}
		if len(out.Caches) < maxCaches {
			out.Caches = append(out.Caches, jobCaches{settledJob: settled})
		}
	}

	var group sync.WaitGroup
	group.Go(func() { out.Pipeline = r.part("/api/v1/runs/" + id + "/pipeline") })
	group.Go(func() { r.placeAndArtifacts(id, run, &out) })
	for i := range out.Failures {
		job := &out.Failures[i]
		group.Go(func() {
			job.Failure = r.part("/api/v1/attempts/" + segment(job.Attempt) + "/failure?budget=6144&limit=10")
		})
	}
	for i := range out.Caches {
		job := &out.Caches[i]
		group.Go(func() { job.Caches = r.part("/api/v1/attempts/" + segment(job.Attempt) + "/summary") })
	}
	group.Wait()
	return out, nil
}

// placeAndArtifacts reads the artifacts and, from the organization they name, where the run came from: the run
// document holds only the repository's id, and neither its branch nor its pull request.
func (r *reader) placeAndArtifacts(id string, run runDocument, out *runDetails) {
	body, fault := r.get("/api/v1/runs/" + id + "/artifacts")
	if fault != nil {
		out.Artifacts, out.Origin, out.Source = Part{Error: fault}, Part{Error: fault}, Part{Error: fault}
		return
	}
	out.Artifacts = Part{Value: body}
	var artifacts struct{ Tenant string }
	if fault := unmarshal(body, &artifacts); fault != nil {
		out.Origin, out.Source = Part{Error: fault}, Part{Error: fault}
		return
	}

	list, fault := decode[repositories](r, "/api/v1/tenants/"+segment(artifacts.Tenant)+"/repos")
	if fault != nil {
		out.Origin, out.Source = Part{Error: fault}, Part{Error: fault}
		return
	}
	at := slices.IndexFunc(list.Repos, func(repo repository) bool { return repo.ID == run.Repo })
	if at < 0 {
		fault := &Fault{http.StatusNotFound, "not_found", "The controller did not list this run's repository."}
		out.Origin, out.Source = Part{Error: fault}, Part{Error: fault}
		return
	}
	name := list.Repos[at].Name
	out.Origin = Part{Value: map[string]string{"tenant": artifacts.Tenant, "repository": name}}

	if !sha.MatchString(run.Sha) {
		out.Source = Part{Error: &Fault{http.StatusNotFound, "not_found", "The run's commit cannot be looked up."}}
		return
	}
	page, fault := decode[runPage](r, "/api/v1/tenants/"+segment(artifacts.Tenant)+"/repos/"+segment(name)+"/runs?limit=100&sha="+run.Sha)
	if fault != nil {
		out.Source = Part{Error: fault}
		return
	}
	for _, listed := range page.Runs {
		if listed.ID == id {
			out.Source = Part{Value: map[string]any{"ref": listed.Ref, "pr": listed.PR}}
			return
		}
	}
	out.Source = Part{Error: &Fault{http.StatusNotFound, "not_found", "The controller did not list this run under its commit."}}
}
