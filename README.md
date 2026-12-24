HeaderGuard
===========

[![CI](https://github.com/danielefrisanco/headerguard/actions/workflows/ci.yml/badge.svg)](https://github.com/danielefrisanco/headerguard/actions/workflows/ci.yml)
[![Gem Version](https://badge.fury.io/rb/header_guard.svg)](https://rubygems.org/gems/header_guard)

A robust and simple-to-use Rack middleware for enforcing modern HTTP security headers, including a highly configurable Content Security Policy (CSP).

HeaderGuard is designed to automatically inject essential security headers like HSTS, X-Content-Type-Options, X-Frame-Options, and a customizable Content Security Policy, making your application significantly more resilient against XSS, clickjacking, and other common attacks.

Installation
------------

HeaderGuard requires Ruby 2.6.6 or later and works with both Rack 2 and Rack 3
(the test suite passes on both). Rails applications on either Rack major are supported.

Add this line to your application's Gemfile:

```ruby
gem 'header_guard'
```
And then execute:

```bash
$ bundle install

```
Usage
-----

### Basic Setup (Recommended)

To enable all default, secure headers, simply include the middleware in your Rack application (e.g., in a Rails config/application.rb or a Rack config.ru).

**For Rails (in `config/application.rb`:**

```ruby
config.middleware.use HeaderGuard::Middleware
```
**For generic Rack apps (in config.ru):**

```ruby
require 'header_guard'
use HeaderGuard::Middleware
run YourApp.new
```
#### Environment-Specific Configuration (Development & Testing)
For local development and testing, you often need to disable the strictest headers, like HSTS (which forces HTTPS) or the CSP (which can block inline scripts for tools).
#### A. Disabling Headers in Development
The simplest approach is to conditionally skip the middleware based on the Rails/Rack environment.

**For Rails (in `config/application.rb`):**
```ruby
unless Rails.env.development? || Rails.env.test?
  config.middleware.use HeaderGuard::Middleware
end

```
#### B. Relaxing Specific Headers for Development

If you only want to relax one or two headers (like HSTS) but keep the others, you can conditionally override the configuration.

**For Rails (in an initializer like `config/initializers/header_guard.rb`):**
```ruby
# Start with an empty configuration hash
header_options = {}

if Rails.env.development? || Rails.env.test?
  # 1. Don't send Strict-Transport-Security for local HTTP development.
  #    nil means "HeaderGuard does not manage this header". (An empty string
  #    is rejected: it would send a malformed header.)
  header_options["Strict-Transport-Security"] = nil
  
  # 2. Relax CSP to allow development tools that rely on 'unsafe-inline' scripts/styles.
  #    This replaces the whole default policy, so include every directive you still want.
  dev_csp = "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'"
  header_options[:content_security_policy] = dev_csp
end

# Apply the middleware with the environment-specific configuration
Rails.application.config.middleware.use HeaderGuard::Middleware, header_options

```



### Configuration Options for Customization

When integrating `HeaderGuard` into your project, you can pass an options hash to the middleware to customize or override any of the default security settings.

#### 1\. Overriding Standard Headers

Any key/value pair passed to the middleware that matches a standard header will override the default value. Header names are matched case-insensitively.

| Header | Default Value | Purpose |
| ----- | ----- | ----- |
| `Strict-Transport-Security` | `max-age=31536000; includeSubDomains` | Enforces HTTPS usage. |
| `X-Content-Type-Options` | `nosniff` | Prevents browser MIME-sniffing. |
| `X-Frame-Options` | `DENY` | Prevents clickjacking (set to `SAMEORIGIN` to allow framing on the same site). |
| `Referrer-Policy` | `strict-origin-when-cross-origin` | Controls referrer information sent with requests. |
| `Cross-Origin-Opener-Policy` | `same-origin-allow-popups` | Isolates the browsing context from cross-origin openers (XS-Leaks, Spectre) while allowing popups you open. |
| `Cross-Origin-Resource-Policy` | `same-origin` | Stops other origins embedding your resources via no-cors requests. |
| `X-Permitted-Cross-Domain-Policies` | `none` | Forbids Flash/Acrobat cross-domain policy files. |
| `Permissions-Policy` | `accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()` | Denies sensitive device features unless enabled. |

**Example: Overriding X-Frame-Options and Referrer-Policy:**
```ruby
# In a Rails initializer or config.ru
config.middleware.use HeaderGuard::Middleware, 
  "X-Frame-Options" => "SAMEORIGIN",
  "Referrer-Policy" => "no-referrer"
```

**Opting into HSTS preload.** The default deliberately omits `preload`. It is the signal for the [browser HSTS preload list](https://hstspreload.org/), which hard-codes your apex domain *and every subdomain* as HTTPS-only inside the browser, and removal takes months. Add it only once you've confirmed every subdomain serves HTTPS:

```ruby
config.middleware.use HeaderGuard::Middleware,
  "Strict-Transport-Security" => "max-age=31536000; includeSubDomains; preload"
```

**`Cross-Origin-Opener-Policy` and popup-based auth.** The default `same-origin-allow-popups` means no cross-origin page can open your site and keep a handle on it, while popups *your* site opens — an OAuth/OIDC provider in popup mode — can still talk back via `window.opener`. Redirect-based flows are unaffected either way.

Two situations need a different value:

```ruby
# Your site *is* the popup (you are the identity provider): the page the client
# opens must keep window.opener, which requires disabling isolation on it.
config.middleware.use HeaderGuard::Middleware, "Cross-Origin-Opener-Policy" => "unsafe-none"

# You open no popups and want the strictest isolation available (also the
# value required, together with COEP, for cross-origin isolated features such
# as SharedArrayBuffer):
config.middleware.use HeaderGuard::Middleware, "Cross-Origin-Opener-Policy" => "same-origin"
```

**Assets embedded by other sites and `Cross-Origin-Resource-Policy`.** `same-origin` prevents other origins from loading your images, scripts or fonts. If your app serves assets meant to be embedded elsewhere, set it to `cross-origin`.
#### 2\. Custom Content Security Policy (CSP)

The default CSP is a strict same-origin baseline:

```
default-src 'self'; base-uri 'self'; font-src 'self'; form-action 'self';
frame-ancestors 'none'; object-src 'none'; script-src 'self'; style-src 'self';
upgrade-insecure-requests
```

Resources may load only from your own origin; plugins, `<base>` tags and object embeds are blocked; inline scripts and styles are not permitted. Most real applications will need to extend this. You can define a custom CSP string to replace the default:

```ruby
custom_csp = "default-src 'self'; script-src 'self' https://trusted.cdn.com;"
use HeaderGuard::Middleware, content_security_policy: custom_csp

```

When extending the policy, add the specific origins you need rather than broad sources. `https:` as a source allows content from *any* HTTPS origin, and `'unsafe-inline'` allows any inline style or script — both let an attacker who can inject markup load or run content of their choosing. If you must allow inline styles (many CSS-in-JS libraries need it), do so knowingly:

```ruby
# Allowing inline styles, explicitly.
use HeaderGuard::Middleware,
  content_security_policy: "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; frame-ancestors 'none'"

```
#### 3\. Report-Only Mode

To test a new CSP without enforcing it, set the report\_only option to true. This will use the Content-Security-Policy-Report-Only header instead of the standard Content-Security-Policy header.

```ruby
# The browser will report violations but will not block resources.
config.middleware.use HeaderGuard::Middleware, report_only: true

```
#### 4\. Restricting to HTML Responses (legacy behaviour)

By default HeaderGuard applies its standard headers to **every** response and the CSP to every **HTML** response, whatever the status code (see *How It Works* below). Versions before 0.2.0 injected nothing unless the response was a 2xx with an HTML content type. If you depend on that narrower behaviour, set `html_only`:

```ruby
# 0.1.x behaviour: inject only on 2xx text/html responses.
config.middleware.use HeaderGuard::Middleware, html_only: true

```
This is a migration aid, not a recommended configuration: it leaves JSON responses without `X-Content-Type-Options`, redirects without HSTS, and error pages without a CSP.

#### 5\. Removing a Default Header

Set a header to `nil` (or `false`) and HeaderGuard stops managing it: the default is not injected, and any value your application sets itself passes through untouched.

```ruby
# Don't send X-Frame-Options; the app sets its own where it needs one.
config.middleware.use HeaderGuard::Middleware, "X-Frame-Options" => nil

```

To stop HeaderGuard sending a CSP at all, for example because your application already builds one elsewhere, pass `false`:

```ruby
# HeaderGuard manages every header except the CSP.
config.middleware.use HeaderGuard::Middleware, content_security_policy: false

```

Note that `content_security_policy: nil` keeps the **default** policy rather than disabling it, so an unset environment variable (`content_security_policy: ENV["CSP"]`) cannot silently drop your CSP. Only an explicit `false` turns it off.

If you use the Rails `content_security_policy` DSL because you need nonces or per-page values, HeaderGuard can now do both: see *Per-Request Policies* and *Nonces* below. Passing `false` and keeping the DSL still works.

#### 6\. Per-Path Overrides

Some routes legitimately need a different policy from the rest of the site: an OAuth callback page that must keep `window.opener`, a widget that other sites embed in a frame, a legacy admin page that still needs inline scripts. Rather than relaxing a header site-wide for the sake of one route, scope the change to that route:

```ruby
config.middleware.use HeaderGuard::Middleware,
  path_overrides: {
    # You are the identity provider: the popup page the client opens must keep window.opener.
    %r{\A/oauth/authorize\z} => { "Cross-Origin-Opener-Policy" => "unsafe-none" },

    # An embeddable widget: framed by other sites, its assets loaded cross-origin.
    %r{\A/embed/} => {
      "X-Frame-Options"              => nil,
      "Cross-Origin-Resource-Policy" => "cross-origin",
      content_security_policy:          "default-src 'self'; frame-ancestors *"
    },

    # Trial a stricter policy on one page before rolling it out.
    "/checkout" => { content_security_policy: "default-src 'none'; script-src 'self'", report_only: true }
  }

```

- A **`Regexp`** key is matched against the request path; a **`String`** key must match the path exactly (it is not a prefix — use a `Regexp` for prefixes). The first matching entry wins.
- The value is an options hash with the same shape as the top level: header overrides, `content_security_policy:`, `report_only:`, `html_only:`. It is layered **on top of** your global configuration, so a path inherits everything it doesn't mention.
- **`Strict-Transport-Security` cannot be overridden per path** and HeaderGuard will refuse to start if you try. HSTS is host-scoped, not per-document: a weaker value sent on one path would update the browser's policy for the entire site.

Anchor your patterns (`\A`, `\z`). `%r{/auth}` also matches `/authors`.

#### 7\. Per-Request Policies

When the policy depends on the request, pass anything that responds to `#call`. It receives the Rack env **after** your application has responded, so the application can leave hints for it:

```ruby
use HeaderGuard::Middleware,
  content_security_policy: ->(env) { "default-src 'self'; img-src 'self' #{env["myapp.image_host"]}" }

```

It returns the policy as a String, or `nil`/`false` to send no CSP with that response. (As an *option*, `nil` keeps the default policy; as a *return value*, it means none.) It also works inside `path_overrides`, and is only called for responses that get a CSP.

When a single page needs something different, the application can set the policy itself. In a Rails controller:

```ruby
request.env["header_guard.content_security_policy"] =
  "default-src 'self'; img-src 'self' https:; form-action 'self' #{redirect_origin}"

```

This replaces the **whole** policy for that response, so repeat every directive you still need. `false` sends no CSP. It takes precedence over the path's policy, which takes precedence over the global one; `report_only` and `html_only` still apply.

**Only put validated values in a policy.** A `;` or a space in a value taken from the request adds directives or sources of the sender's choosing, and HeaderGuard cannot tell those from yours.

**When something goes wrong**, HeaderGuard logs it and still serves the page. The log is `env["rack.logger"]`, the Rails logger or `env["rack.errors"]`, whichever is found first.

| Problem | What is sent |
| ----- | ----- |
| The callable raises, or returns an empty, non-String or control-character value | **No CSP** |
| The env value is empty, not a String, or contains a control character | The configured policy |

If a page must never go out without a policy, rescue inside your callable and return a fallback.

#### 8\. Nonces

A nonce allows one specific inline `<script>` or `<style>` without opening the door to all of them with `'unsafe-inline'`. Turn it on and write `{nonce}` where the policy should have it:

```ruby
use HeaderGuard::Middleware,
  csp_nonce: true,
  content_security_policy: "default-src 'self'; script-src 'self' {nonce}; object-src 'none'"

```

HeaderGuard generates a new nonce for each request before calling your application. Put it on your tags with `HeaderGuard.csp_nonce(env)`:

```erb
<script nonce="<%= HeaderGuard.csp_nonce(env) %>">start();</script>
```

`{nonce}` becomes the whole source, quotes included (`'nonce-R4nd0m…'`), so don't add quotes or `nonce-` yourself. It is also replaced in policies from a callable or from the env. Directives that don't mention it never get a nonce, and the default policy doesn't use one.

If your application already has a nonce, pass a callable that returns it. It is called after the application has responded, and only when the policy uses `{nonce}`. Your views then keep using your own helper, not `HeaderGuard.csp_nonce`.

If you use `Rack::ConditionalGet`, put HeaderGuard before it. Otherwise a `304 Not Modified` can carry a new nonce, which blocks the scripts in the page the browser has cached.

##### Nonces in Rails

Rails generates a nonce and puts it on the tags of `javascript_importmap_tags`, `csp_meta_tag` and `nonce: true` helpers. This setup sends that same nonce from HeaderGuard:

```ruby
# config/initializers/header_guard.rb
Rails.application.configure do
  config.content_security_policy_nonce_generator = ->(_request) { SecureRandom.base64(16) }

  # Deliberately empty: csp_meta_tag renders nothing unless a policy is configured.
  config.content_security_policy {}

  # Takes the place of the middleware that writes Rails' own CSP header.
  config.middleware.swap ActionDispatch::ContentSecurityPolicy::Middleware, HeaderGuard::Middleware,
    content_security_policy: "default-src 'self'; script-src 'self' {nonce}; style-src 'self' {nonce}; object-src 'none'",
    csp_nonce: ->(env) { ActionDispatch::Request.new(env).content_security_policy_nonce }
end

```

Use `swap` rather than `use`. `use` places HeaderGuard after `Rack::ConditionalGet` (see above), and leaves Rails' middleware sending an empty CSP on non-HTML responses.

Coming from the Rails DSL:

| Rails setting | Now |
| ----- | ----- |
| `config.content_security_policy_nonce_generator` | Stays, required |
| `config.content_security_policy_nonce_directives`, `config.content_security_policy_nonce_auto` | Stay if you use them. They decide which tags get a nonce, no longer what the header says |
| `config.content_security_policy { ... }` | The directives move to `content_security_policy:`; the block stays, empty |
| `config.content_security_policy_report_only` | Becomes `report_only:` |
| `content_security_policy do ... end` in a controller | No longer has any effect; set `request.env["header_guard.content_security_policy"]` |

**Turbo.** Turbo reads the nonce from `csp_meta_tag`. Give `style-src` a `{nonce}` as well, or Turbo's progress bar is blocked. After a Turbo visit the browser keeps enforcing the policy of the first page it loaded, so with a nonce per request, inline scripts in the `<body>` of later pages do not run. The importmap tags are not affected. Either move those scripts into modules, or keep one nonce per session, which is weaker because the value is reused:

```ruby
config.content_security_policy_nonce_generator = ->(request) { request.session[:csp_nonce] ||= SecureRandom.base64(16) }

```

#### 9\. Validation

Every option is checked when the middleware is constructed, and HeaderGuard raises `ArgumentError` with a specific message rather than starting with a weakened policy:

- an unrecognised Symbol option (`reprot_only: true` used to emit a junk header and silently *enforce* the CSP it was meant to only report on);
- a header name that isn't a valid HTTP token, or that names the CSP (use `content_security_policy:` instead);
- a header value or CSP that isn't a `String`, is empty, or contains a control character — a CR/LF would let a value injected from configuration split the response;
- `report_only` / `html_only` values that aren't `true` or `false`;
- a `csp_nonce` that isn't `true`, `false` or callable, or that is set inside a path override;
- a policy that uses `{nonce}` without `csp_nonce`, or with quotes or a prefix around it;
- `Strict-Transport-Security` inside a path override.

What a callable returns, and what the application puts in the env, can only be checked per request: see *Per-Request Policies*.

How It Works
------------

HeaderGuard hooks into the Rack request lifecycle and, on every response passing through it:

1.  **Header Merging:** At startup it validates your options, then merges any custom headers over the defaults, ensuring user configuration takes precedence. Per-path overrides are layered over that once more. On each request it picks the policy for the request path. With `csp_nonce: true` it also generates the request's nonce, before calling your application.
    
2.  **Standard Header Injection:** It injects every header in the table above (HSTS, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, the cross-origin isolation headers and `Permissions-Policy`) on **every** response, regardless of status code or content type. HSTS matters most on the HTTP→HTTPS redirect, and `nosniff` exists precisely to protect non-HTML bodies such as JSON.
    
3.  **CSP Injection:** It injects the configured Content Security Policy — using either the standard enforcement header or the Report-Only header — on every response whose `Content-Type` is `text/html` or `application/xhtml+xml`, **including error pages**. Error pages routinely reflect user input and are a classic XSS surface, so they need a policy at least as much as a 200 does. Non-HTML responses do not receive a CSP, as it governs documents only. A policy set by the application for that request comes first, then the path's, then the global one; a callable is called at this point, and `{nonce}` is filled in.
    
Header names are handled case-insensitively and always written in lowercase, as the Rack 3 SPEC requires, so both Rack 2 and Rack 3 style applications are supported.

Development
-----------

The suite uses RSpec and Rack::Test. You need Ruby 2.6.6 or later and Bundler.

```bash
git clone https://github.com/danielefrisanco/headerguard
cd headerguard
bundle install
bundle exec rake        # runs the suite; same as `bundle exec rspec`
```

The middleware supports both Rack majors, and CI runs the suite against each on every
push. To do the same locally, use the per-Rack gemfiles:

```bash
BUNDLE_GEMFILE=gemfiles/rack_2.gemfile bundle install
BUNDLE_GEMFILE=gemfiles/rack_2.gemfile bundle exec rspec

BUNDLE_GEMFILE=gemfiles/rack_3.gemfile bundle install
BUNDLE_GEMFILE=gemfiles/rack_3.gemfile bundle exec rspec
```

The Rails setup from *Nonces in Rails* has its own specs, which need Ruby 3.2 or later:

```bash
BUNDLE_GEMFILE=gemfiles/rails_8.gemfile bundle install
BUNDLE_GEMFILE=gemfiles/rails_8.gemfile bundle exec rspec spec/rails/csp_nonce_spec.rb
```

Examples run in random order; a failing seed is printed and can be replayed with
`bundle exec rspec --seed N`.

Contributing
------------

Bug reports and pull requests are welcome on GitHub at [https://github.com/danielefrisanco/headerguard](https://github.com/danielefrisanco/headerguard).