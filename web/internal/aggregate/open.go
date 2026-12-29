package aggregate

import (
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// Frames before the line that is looked for that come with the page: a frame may be one line, and with fewer than
	// a third of a screen above it the line would move when the browser reads the rest.
	framesBefore = 40
	framesFirst  = 120
	// Of a log that is still written: about as many as a screen holds.
	framesLast = 40
	// Past the last line of any log: the controller answers with where the log ends.
	beyond = 1<<53 - 1

	// Text that is sent before the frame the page opens at, and after it: some screens, whatever a frame holds.
	textBefore = 12_000
	textAfter  = 24_000

	maxFindings = 20
	// What was recognised in the output stands beside the log. The page does not wait longer for it.
	patience = 250 * time.Millisecond
)

var (
	jobID     = regexp.MustCompile("^job_[0-9a-f-]{36}$")
	attemptID = regexp.MustCompile("^att_[0-9a-f-]{36}$")
)

var (
	noRun     = &Fault{http.StatusNotFound, "not_found", "There is no such run."}
	noJob     = &Fault{http.StatusNotFound, "not_found", "This run has no such job."}
	noAttempt = &Fault{http.StatusNotFound, "not_found", "This job has no such attempt."}
)

type snapshot struct {
	Finished bool `json:"finished"`
	Run      struct {
		Jobs []openJob `json:"jobs"`
	} `json:"run"`
}

type openJob struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	State      string `json:"state"`
	Terminal   bool   `json:"terminal"`
	Attempt    string `json:"attempt"`
	Timestamps struct {
		Leased int64 `json:"leased_ms"`
	} `json:"timestamps"`
	Failure *struct {
		LogSeq  *int64 `json:"log_seq"`
		LogLine *int64 `json:"log_line"`
		EndLine *int64 `json:"end_line"`
	} `json:"failure"`
}

// The parts of a compiled pipeline that the page shows. The scripts of its steps are not among them.
type pipeline struct {
	Jobs []plannedJob `json:"jobs"`
}

type plannedJob struct {
	Name        string   `json:"name"`
	Needs       []string `json:"needs"`
	Image       string   `json:"image"`
	CPUMillis   int64    `json:"cpu_millis"`
	MemoryBytes int64    `json:"memory_bytes"`
	Services    []struct {
		Name string `json:"name"`
	} `json:"services"`
	Steps []struct {
		ID          string `json:"id"`
		TimeoutSecs int64  `json:"timeout_secs"`
	} `json:"steps"`
}

type opening struct {
	Snapshot jsontext.Value  `json:"snapshot,omitzero"`
	Pipeline *Part[pipeline] `json:"pipeline,omitzero"`
	// Null where no job is chosen: the page then shows what there is about the run as a whole.
	Opened *opened `json:"opened"`
}

// deleted says when a log was deleted, and by whom unless its time was over.
type deleted struct {
	At int64          `json:"expired_ms"`
	By jsontext.Value `json:"deleted_by"`
}

// opened is one job with the beginning of what is read of its log.
type opened struct {
	Job string `json:"job"`
	// Null while no worker has taken the job.
	Attempt *string `json:"attempt"`
	// The job has run again since.
	Earlier  bool           `json:"earlier"`
	Steps    []logStep      `json:"steps"`
	Points   jsontext.Value `json:"points"`
	Complete bool           `json:"complete"`
	Expired  *deleted       `json:"expired"`
	// The services that had ended by themselves before the last step was over.
	ServicesEnded []string `json:"services_ended"`
	// How the job's finalizer went wrong; empty when it did not.
	Finalizer string `json:"finalizer"`
	Given     *given `json:"given"`
	// The steps that are open at first.
	Open []int `json:"open"`
	// The line that was asked for.
	Asked *spot `json:"asked"`
	// The line that states the error.
	Error *spot `json:"error"`
	// Where the log opens: without a line at its end while it is written, and else at its beginning.
	Goal     *spot     `json:"goal"`
	Findings []finding `json:"findings"`
}

type spot struct {
	Seq int64 `json:"seq"`
	Row int64 `json:"row"`
}

type logStep struct {
	Index    int    `json:"index"`
	ID       string `json:"id"`
	Outcome  string `json:"outcome,omitzero"`
	Allowed  string `json:"allowed,omitzero"`
	ExitCode *int   `json:"exit_code,omitzero"`
	Duration *int64 `json:"duration_ns,omitzero"`
}

type frame struct {
	Seq    int64  `json:"seq"`
	Step   int    `json:"step"`
	Stream string `json:"stream"`
	Text   string `json:"text"`
}

type logPage struct {
	Attempt   string         `json:"attempt"`
	FirstLine *int64         `json:"first_line"`
	Frames    []frame        `json:"frames"`
	Complete  bool           `json:"complete"`
	Gaps      jsontext.Value `json:"gaps"`
	NextAfter *int64         `json:"next_after"`
	StepDone  bool           `json:"step_done"`
	Seek      *struct {
		After int64 `json:"after"`
	} `json:"seek,omitzero"`
}

type given struct {
	Page  logPage `json:"page"`
	After int64   `json:"after"`
	Step  int     `json:"step"`
}

type finding struct {
	Severity string `json:"severity"`
	Message  string `json:"message"`
	Place    string `json:"place,omitzero"`
	Seq      int64  `json:"seq"`
}

// Run answers with all that the run page opens with: the run, its plan, and one job with the lines it opens at.
// `job` and `attempt` name what is opened, `seq` and `row` a line; without them it is chosen. `view=summary` opens
// no job, and `view=job` leaves out what the page has already.
func (s *Server) Run(w http.ResponseWriter, r *http.Request) {
	id, query := r.PathValue("id"), r.URL.Query()
	s.answer(w, r, func(read *reader) (any, *Fault) {
		if !runID.MatchString(id) {
			return nil, noRun
		}
		return read.page(id, query)
	})
}

func (r *reader) page(id string, query url.Values) (any, *Fault) {
	path := "/api/v1/runs/" + id
	var planned Part[pipeline]
	var group sync.WaitGroup
	group.Go(func() { planned = part[pipeline](r, path+"/pipeline") })
	// Without `since` it is answered at once, and with the version that updates go on from.
	raw, fault := get[jsontext.Value](r, path+"/wait")
	if fault != nil {
		return nil, fault
	}
	var run snapshot
	if json.Unmarshal(raw, &run) != nil {
		return nil, unreadable
	}
	var out opening
	view := query.Get("view")
	if view != "summary" {
		job, attempt, fault := r.chosen(id, run, query.Get("job"), query.Get("attempt"))
		if fault != nil {
			return nil, fault
		}
		if job != nil {
			plan := func() []logStep { group.Wait(); return planOf(planned.Value, job.Name) }
			out.Opened = r.open(*job, attempt, askedFor(query), plan)
		}
	}
	group.Wait()
	if view != "job" {
		out.Snapshot, out.Pipeline = raw, &planned
	}
	return out, nil
}

// chosen is the job that is opened, and the attempt of it: the one that was named, or what somebody comes for.
func (r *reader) chosen(id string, run snapshot, job, attempt string) (*openJob, string, *Fault) {
	jobs := run.Run.Jobs
	if job == "" && attempt == "" {
		if found := firstLook(run); found != nil {
			return found, found.Attempt, nil
		}
		return nil, "", nil
	}
	if job != "" && !jobID.MatchString(job) {
		return nil, "", noJob
	}
	named := func(is func(openJob) bool) *openJob {
		if at := slices.IndexFunc(jobs, is); at >= 0 {
			return &jobs[at]
		}
		return nil
	}
	if attempt == "" {
		found := named(func(each openJob) bool { return each.ID == job })
		if found == nil {
			return nil, "", noJob
		}
		return found, found.Attempt, nil
	}
	if !attemptID.MatchString(attempt) {
		return nil, "", noAttempt
	}
	found := named(func(each openJob) bool { return each.Attempt == attempt })
	if found == nil {
		// The run names only current attempts. An earlier one knows its own job.
		of, fault := get[struct {
			Run string `json:"run"`
			Job string `json:"job"`
		}](r, "/api/v1/attempts/"+attempt+"/failure?budget=1&limit=1")
		if fault != nil {
			return nil, "", fault
		}
		if of.Run != id {
			return nil, "", noAttempt
		}
		found = named(func(each openJob) bool { return each.ID == of.Job })
	}
	if found == nil || job != "" && found.ID != job {
		return nil, "", noAttempt
	}
	return found, attempt, nil
}

// firstLook is the job a run is opened for: the first that failed, while it runs the one that has run the longest, or
// the only one. A failure of the machine comes after those of the change, and one that is allowed after
// both.
func firstLook(run snapshot) *openJob {
	jobs := run.Run.Jobs
	var best *openJob
	rank := math.MaxInt64
	for i := range jobs {
		job, at := &jobs[i], math.MaxInt64
		switch job.State {
		case "failed", "timed_out":
			if run.Finished {
				at = 0
			}
		case "infra_failed":
			if run.Finished {
				at = 1
			}
		case "allowed_failure":
			if run.Finished {
				at = 2
			}
		case "leased", "preparing", "running", "finalizing":
			at = int(job.Timestamps.Leased)
		}
		if at < rank {
			best, rank = job, at
		}
	}
	if best == nil && len(jobs) == 1 {
		return &jobs[0]
	}
	return best
}

func askedFor(query url.Values) *spot {
	seq, err := strconv.ParseInt(query.Get("seq"), 10, 53)
	if err != nil || seq <= 0 {
		return nil
	}
	row, err := strconv.ParseInt(query.Get("row"), 10, 53)
	if err != nil || row < 0 {
		row = 0
	}
	return &spot{seq, row}
}

func planOf(planned pipeline, name string) []logStep {
	for _, job := range planned.Jobs {
		if job.Name != name {
			continue
		}
		steps := make([]logStep, len(job.Steps))
		for i, step := range job.Steps {
			steps[i] = logStep{Index: i, ID: step.ID}
		}
		return steps
	}
	return nil
}

func (r *reader) open(job openJob, attempt string, asked *spot, plan func() []logStep) *opened {
	out := &opened{Job: job.ID, Points: jsontext.Value("[]"), Asked: asked}
	if attempt == "" {
		out.Steps = plan()
		return out
	}
	out.Attempt, out.Earlier = &attempt, attempt != job.Attempt
	live := !out.Earlier && !job.Terminal
	of := "/api/v1/attempts/" + attempt
	logs := of + "/logs"
	reason := job.Failure
	if out.Earlier {
		reason = nil
	}

	var settled struct {
		Present   bool      `json:"present"`
		Steps     []logStep `json:"steps"`
		Ended     []string  `json:"services_ended"`
		Finalizer *struct {
			Annotation string `json:"annotation"`
		} `json:"finalizer"`
	}
	var page *given
	var group sync.WaitGroup
	group.Go(func() { _ = r.into(of+"/steps", &settled) })
	group.Go(func() {
		outline, fault := get[struct {
			Complete bool           `json:"complete"`
			Points   jsontext.Value `json:"points"`
			Expired  *int64         `json:"expired_ms"`
			By       jsontext.Value `json:"deleted_by"`
		}](r, logs+"/outline?points=512")
		if fault == nil {
			out.Complete = outline.Complete
			if outline.Expired != nil {
				out.Expired = &deleted{At: *outline.Expired, By: outline.By}
			}
			if len(outline.Points) > 0 {
				out.Points = outline.Points
			}
		}
	})
	if !live && job.State != "passed" {
		group.Go(func() { out.Findings = r.findings(of) })
	}
	switch {
	case asked != nil:
		out.Goal = asked
	case reason != nil && reason.LogSeq != nil:
		out.Goal = &spot{Seq: *reason.LogSeq}
	case reason != nil && reason.EndLine != nil:
		// No line states the error, so the log opens where the step that failed stopped, and not where its cleanup did.
		end, fault := get[logPage](r, fmt.Sprintf("%s?line=%d&limit=1", logs, *reason.EndLine))
		if fault == nil && len(end.Frames) > 0 {
			out.Goal = &spot{Seq: end.Frames[0].Seq}
		}
	}
	if out.Goal != nil || live {
		page = r.around(logs, out.Goal)
	}
	group.Wait()

	out.Steps = plan()
	if settled.Present {
		out.ServicesEnded = settled.Ended
		if settled.Finalizer != nil {
			out.Finalizer = settled.Finalizer.Annotation
		}
		for _, step := range settled.Steps {
			if at := slices.IndexFunc(out.Steps, func(each logStep) bool { return each.Index == step.Index }); at >= 0 {
				out.Steps[at] = step
			} else {
				out.Steps = append(out.Steps, step)
			}
		}
	}
	switch {
	case page != nil:
		out.Open = []int{page.Step}
	case len(out.Steps) == 1:
		out.Open = []int{out.Steps[0].Index}
	default:
		var allowed []int
		for _, step := range out.Steps {
			switch step.Outcome {
			case "", "passed", "not_run", "skipped":
			case "allowed_failure":
				allowed = append(allowed, step.Index)
			default:
				out.Open = append(out.Open, step.Index)
			}
		}
		// A failure that is allowed is not why the job failed.
		if len(out.Open) == 0 {
			out.Open = allowed
		}
	}
	if page == nil && !live && len(out.Open) > 0 {
		// Otherwise what is below it moves down when its lines come.
		begin, fault := get[logPage](r, fmt.Sprintf("%s?step=%d&after=0&limit=%d", logs, out.Open[0], framesFirst))
		if fault == nil && len(begin.Frames) > 0 {
			page = cut(begin, 0, &spot{})
			page.Step = out.Open[0]
		}
	}
	if page != nil {
		page.Page.Seek = nil
		out.Given, out.Complete = page, out.Complete || page.Page.Complete
	}
	if reason != nil && reason.LogSeq != nil {
		out.Error = &spot{Seq: *reason.LogSeq}
		if page != nil && reason.LogLine != nil {
			out.Error.Row = rowOf(page.Page, *reason.LogSeq, *reason.LogLine)
		}
		if asked == nil {
			out.Goal = out.Error
		}
	}
	return out
}

// around reads the lines around a place, or without one the last. Null when there are none.
func (r *reader) around(logs string, goal *spot) *given {
	var after int64
	if goal != nil {
		after = max(0, goal.Seq-1-framesBefore)
	} else {
		end, fault := get[logPage](r, fmt.Sprintf("%s?line=%d&limit=1", logs, int64(beyond)))
		if fault != nil || end.Seek == nil {
			return nil
		}
		after = max(0, end.Seek.After-framesLast)
	}
	page, fault := get[logPage](r, fmt.Sprintf("%s?after=%d&limit=%d", logs, after, framesFirst))
	if fault != nil || len(page.Frames) == 0 {
		return nil
	}
	out := cut(page, after, goal)
	at := len(out.Page.Frames) - 1
	if goal != nil {
		at = lastUpTo(out.Page.Frames, goal.Seq)
	}
	out.Step = out.Page.Frames[at].Step
	return out
}

// lastUpTo is the frame a place is in, or the first.
func lastUpTo(frames []frame, seq int64) int {
	at := 0
	for i := range frames {
		if frames[i].Seq <= seq {
			at = i
		}
	}
	return at
}

// cut keeps the part of a page that is worth sending: around a place, or without one its end. The rest is read when
// somebody comes near it.
func cut(page logPage, after int64, goal *spot) *given {
	frames := page.Frames
	at, before := len(frames)-1, textAfter
	if goal != nil {
		at, before = lastUpTo(frames, goal.Seq), textBefore
	}
	// One frame before and one after it always: a line is read with what led to it, and what follows the step stays below.
	from, to := max(0, at-1), min(len(frames), at+2)
	for left := before; from > 0; from-- {
		if left -= len(frames[from-1].Text); left < 0 {
			break
		}
	}
	for left := textAfter; to < len(frames); to++ {
		if left -= len(frames[to].Text); left < 0 {
			break
		}
	}
	if page.FirstLine != nil {
		line := *page.FirstLine
		for _, dropped := range frames[:from] {
			line += int64(strings.Count(dropped.Text, "\n"))
		}
		page.FirstLine = &line
	}
	if to < len(frames) {
		next := frames[to-1].Seq
		page.NextAfter, page.StepDone = &next, false
	}
	if from > 0 {
		after = frames[from].Seq - 1
	}
	page.Frames = frames[from:to]
	return &given{Page: page, After: after}
}

// rowOf is which of its frame's lines a line of the whole log is.
func rowOf(page logPage, seq, line int64) int64 {
	if page.FirstLine == nil {
		return 0
	}
	first := *page.FirstLine
	for _, each := range page.Frames {
		if each.Seq < seq {
			first += int64(strings.Count(each.Text, "\n"))
		}
	}
	return max(0, line-first)
}

// findings are the errors and warnings that were recognised, with the frame each stands in.
func (r *reader) findings(attempt string) []finding {
	ctx, cancel := context.WithTimeout(r.ctx, patience)
	defer cancel()
	short := *r
	short.ctx = ctx
	account, fault := get[struct {
		Reports []struct {
			Report struct {
				Diagnostics []struct {
					Severity string `json:"severity"`
					Message  string `json:"message"`
					Source   *struct {
						Path string `json:"path"`
						Line int64  `json:"line"`
					} `json:"source"`
					Evidence []struct {
						Start struct {
							Sequence int64 `json:"sequence"`
						} `json:"start"`
					} `json:"evidence"`
				} `json:"diagnostics"`
			} `json:"report"`
		} `json:"reports"`
	}](&short, attempt+"/failure")
	if fault != nil {
		return nil
	}
	var out []finding
	for _, each := range account.Reports {
		for _, said := range each.Report.Diagnostics {
			if len(said.Evidence) == 0 || len(out) == maxFindings {
				continue
			}
			message, _, _ := strings.Cut(said.Message, "\n")
			found := finding{Severity: "error", Message: message, Seq: said.Evidence[0].Start.Sequence}
			if said.Severity == "warning" {
				found.Severity = "warning"
			}
			if said.Source != nil {
				found.Place = said.Source.Path
				if said.Source.Line > 0 {
					found.Place += fmt.Sprintf(":%d", said.Source.Line)
				}
			}
			out = append(out, found)
		}
	}
	return out
}
