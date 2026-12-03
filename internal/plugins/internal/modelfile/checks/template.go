package checks

import "github.com/safedep/vet/v2/internal/plugins/internal/modelfile/check"

// templateChecks read chat templates (FOU-707).
var templateChecks = []check.Check{poisonedChatTemplate, chatTemplateReview}
