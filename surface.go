package cloudthinker

import (
	"context"
	"fmt"
	"strings"
)

// SurfaceHeader is the canonical HTTP header sent on every SDK request to
// identify the calling distribution surface.
const SurfaceHeader = "X-CloudThinker-Surface"

// ClientSurface identifies the CloudThinker distribution surface invoking the
// public API.
type ClientSurface string

const (
	SurfaceAPI     ClientSurface = "api"
	SurfaceCLI     ClientSurface = "cli"
	SurfaceMCP     ClientSurface = "mcp"
	SurfaceDesktop ClientSurface = "desktop"
	SurfaceCICD    ClientSurface = "cicd"
	SurfaceEmbed   ClientSurface = "embed"
	SurfaceMobile  ClientSurface = "mobile"
)

// String returns the canonical lowercase wire string sent in
// X-CloudThinker-Surface and User-Agent.
func (s ClientSurface) String() string {
	return string(s)
}

// IsValid reports whether s is one of the seven supported CloudThinker surfaces.
func (s ClientSurface) IsValid() bool {
	switch s {
	case SurfaceAPI,
		SurfaceCLI,
		SurfaceMCP,
		SurfaceDesktop,
		SurfaceCICD,
		SurfaceEmbed,
		SurfaceMobile:
		return true
	default:
		return false
	}
}

// ParseClientSurface parses a surface name (case-insensitive, accepting cicd,
// ci_cd, and ci-cd) into a validated ClientSurface.
func ParseClientSurface(raw string) (ClientSurface, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "api":
		return SurfaceAPI, nil
	case "cli":
		return SurfaceCLI, nil
	case "mcp":
		return SurfaceMCP, nil
	case "desktop":
		return SurfaceDesktop, nil
	case "cicd", "ci_cd", "ci-cd":
		return SurfaceCICD, nil
	case "embed":
		return SurfaceEmbed, nil
	case "mobile":
		return SurfaceMobile, nil
	default:
		return "", &ConfigError{
			Message: fmt.Sprintf("unknown client surface: %q", raw),
		}
	}
}

// MarshalText implements encoding.TextMarshaler.
func (s ClientSurface) MarshalText() ([]byte, error) {
	if !s.IsValid() {
		return nil, &ConfigError{Message: fmt.Sprintf("unknown client surface: %q", string(s))}
	}
	return []byte(s), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (s *ClientSurface) UnmarshalText(text []byte) error {
	parsed, err := ParseClientSurface(string(text))
	if err != nil {
		return err
	}
	*s = parsed
	return nil
}

// ConfirmDecision is the outcome of a client-side confirmation hook.
// Client-side confirmation is an interactive UX guard only; it never bypasses
// server-side policy or approval enforcement.
type ConfirmDecision string

const (
	ConfirmAllow ConfirmDecision = "allow"
	ConfirmDeny  ConfirmDecision = "deny"
)

// ConfirmRequest describes a write operation presented to a ConfirmHandler
// before the request is dispatched over the network.
type ConfirmRequest struct {
	Surface   ClientSurface
	Operation string
	Method    string
	Path      string
	Target    string
	Summary   string
}

// ConfirmHandler is an optional interactive confirmation hook used by Desktop,
// Embed, Mobile, or CLI hosts. Per ADR-0172, API/SDK and CI/CD surfaces default
// to nil (no client-side confirmation prompt).
type ConfirmHandler interface {
	Confirm(ctx context.Context, req ConfirmRequest) (ConfirmDecision, error)
}

// ConfirmFunc adapts a plain function to the ConfirmHandler interface.
type ConfirmFunc func(ctx context.Context, req ConfirmRequest) (ConfirmDecision, error)

// Confirm invokes f(ctx, req).
func (f ConfirmFunc) Confirm(ctx context.Context, req ConfirmRequest) (ConfirmDecision, error) {
	return f(ctx, req)
}

// SurfaceProfile configures the caller surface header, sanitized User-Agent
// metadata, and optional interactive confirmation hook.
type SurfaceProfile struct {
	Surface    ClientSurface
	AppName    string
	AppVersion string
	Confirm    ConfirmHandler
}

// NewSurfaceProfile returns a SurfaceProfile for the given surface with no
// client-side confirmation hook (per ADR-0172).
func NewSurfaceProfile(surface ClientSurface) SurfaceProfile {
	return SurfaceProfile{
		Surface: surface,
	}
}

// WithApp returns a copy of p with sanitized host application metadata appended
// to User-Agent.
func (p SurfaceProfile) WithApp(name, version string) SurfaceProfile {
	if trimmed := strings.TrimSpace(name); trimmed != "" {
		p.AppName = sanitizeUAToken(trimmed)
	}
	if trimmed := strings.TrimSpace(version); trimmed != "" {
		p.AppVersion = sanitizeUAToken(trimmed)
	}
	return p
}

// WithConfirm returns a copy of p with the given interactive confirmation hook.
func (p SurfaceProfile) WithConfirm(handler ConfirmHandler) SurfaceProfile {
	p.Confirm = handler
	return p
}

// HasConfirmHandler reports whether an interactive confirmation hook is installed.
func (p SurfaceProfile) HasConfirmHandler() bool {
	return p.Confirm != nil
}

func (p SurfaceProfile) normalized() (SurfaceProfile, error) {
	out := p
	if out.Surface == "" {
		out.Surface = SurfaceAPI
	}
	if !out.Surface.IsValid() {
		return SurfaceProfile{}, &ConfigError{
			Message: fmt.Sprintf("unknown client surface: %q", string(out.Surface)),
		}
	}
	if out.AppName != "" {
		out.AppName = sanitizeUAToken(out.AppName)
	}
	if out.AppVersion != "" {
		out.AppVersion = sanitizeUAToken(out.AppVersion)
	}
	return out, nil
}

// UserAgent formats the sanitized User-Agent header value containing the SDK
// version, surface tag, and optional host application tag.
func (p SurfaceProfile) UserAgent(sdkVersion string) string {
	surface := p.Surface
	if surface == "" {
		surface = SurfaceAPI
	}
	var b strings.Builder
	b.WriteString("cloudthinker-sdk-go/")
	b.WriteString(sanitizeUAToken(sdkVersion))
	b.WriteString(" (surface=")
	b.WriteString(surface.String())
	b.WriteByte(')')
	if appName := sanitizeUAToken(p.AppName); appName != "" {
		b.WriteByte(' ')
		b.WriteString(appName)
		if appVersion := sanitizeUAToken(p.AppVersion); appVersion != "" {
			b.WriteByte('/')
			b.WriteString(appVersion)
		}
	}
	return b.String()
}

func sanitizeUAToken(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(trimmed))
	for i := 0; i < len(trimmed); i++ {
		ch := trimmed[i]
		if ch >= 0x21 && ch <= 0x7e && ch != '(' && ch != ')' {
			b.WriteByte(ch)
		}
	}
	return b.String()
}
