package web

import (
	"net/http"
	"strings"

	"github.com/Yakiyo/sapling/internal/exercises"
)

// ExercisesPageData powers exercises_list.html.
type ExercisesPageData struct {
	PageData
	Exercises []exercises.Exercise
}

// ExercisePageData powers exercise_detail.html.
type ExercisePageData struct {
	PageData
	Exercise  exercises.Exercise
	Prev      *exercises.Exercise
	Next      *exercises.Exercise
	Available bool // false when --secure-only disabled the page this guide uses
}

func (s *Server) handleExercises(w http.ResponseWriter, r *http.Request) {
	s.render(w, http.StatusOK, "exercises_list.html", ExercisesPageData{
		PageData:  s.pageData(w, r, "Exercises", "portal", "exercises"),
		Exercises: exercises.All(),
	})
}

func (s *Server) handleExercise(w http.ResponseWriter, r *http.Request) {
	ex, prev, next := exercises.Find(r.PathValue("slug"))
	if ex == nil {
		http.NotFound(w, r)
		return
	}

	guide := *ex // the catalog is shared, so fill in the address on a copy
	guide.Steps = withAddr(ex.Steps, r.Host)
	guide.Solution = withAddr(ex.Solution, r.Host)

	s.render(w, http.StatusOK, "exercise_detail.html", ExercisePageData{
		PageData:  s.pageData(w, r, ex.Task+": "+ex.Title, "portal", "exercises"),
		Exercise:  guide,
		Prev:      prev,
		Next:      next,
		Available: s.cfg.VulnEnabled() || !ex.NeedsVuln,
	})
}

// withAddr fills in the address the student is using, so commands can be
// copied as they are whatever port Sapling runs on.
func withAddr(steps []exercises.Step, addr string) []exercises.Step {
	out := make([]exercises.Step, len(steps))
	for i, st := range steps {
		st.Code = strings.ReplaceAll(st.Code, exercises.AddrPlaceholder, addr)
		out[i] = st
	}
	return out
}
