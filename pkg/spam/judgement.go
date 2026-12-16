package spam

import "context"

type personalJudgementKey struct{}

// WithPersonalJudgement marks ctx as carrying a user's personal judgement of
// mail, such as "I don't want this" rather than "this is spam". Moves made
// under it train only that user's own classifier: not the shared model,
// fuzzy signatures or sender reputation, which act for every user.
func WithPersonalJudgement(ctx context.Context) context.Context {
	return context.WithValue(ctx, personalJudgementKey{}, true)
}

// PersonalJudgement reports whether ctx was marked by WithPersonalJudgement.
func PersonalJudgement(ctx context.Context) bool {
	personal, _ := ctx.Value(personalJudgementKey{}).(bool)
	return personal
}
