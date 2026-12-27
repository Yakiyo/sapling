package webassets

import "embed"

// Files embeds HTML templates and static CSS/JS assets directly into the
// compiled Sapling binary so it runs with zero external runtime files.
//
//go:embed templates static
var Files embed.FS
