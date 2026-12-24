# frozen_string_literal: true

# Proves the Rails setup documented in the README ("Nonces in Rails") on a real
# Rails application with importmap-rails. Not part of the default run, because
# it needs Rails: see gemfiles/rails_8.gemfile.

ENV["RAILS_ENV"] = "test"

require "logger"
require "action_controller/railtie"
require "importmap-rails"

module CspNonceSpec
  class Application < Rails::Application
    config.load_defaults 8.1
    config.root = __dir__
    config.eager_load = false
    config.logger = Logger.new(IO::NULL)
    config.secret_key_base = "x" * 64
    config.hosts.clear

    # --- The README setup, start ---
    config.content_security_policy_nonce_generator = ->(_request) { SecureRandom.base64(16) }
    config.content_security_policy {} # rubocop:disable Lint/EmptyBlock

    config.middleware.swap ActionDispatch::ContentSecurityPolicy::Middleware, HeaderGuard::Middleware,
                           content_security_policy: "default-src 'self'; script-src 'self' {nonce}",
                           csp_nonce: ->(env) { ActionDispatch::Request.new(env).content_security_policy_nonce }
    # --- The README setup, end ---
  end

  class PagesController < ActionController::Base
    PAGE = "<head><%= csp_meta_tag %><%= javascript_importmap_tags %></head>"
    LAST_MODIFIED = "Thu, 01 Jan 2026 00:00:00 GMT"

    def page
      render inline: PAGE
    end

    def consent
      request.env["header_guard.content_security_policy"] =
        "script-src 'self' {nonce}; form-action 'self' https://client.example"
      render inline: PAGE
    end

    def without_tags
      render html: "ok"
    end

    def dated
      response.headers["last-modified"] = LAST_MODIFIED
      render inline: PAGE
    end

    def data
      render json: {}
    end
  end

  Application.initialize!
  Application.importmap.draw { pin "application" }
  Application.routes.draw do
    %w[page consent without_tags dated data].each { |name| get name, to: "csp_nonce_spec/pages##{name}" }
  end
end

RSpec.describe "Rails nonces" do
  include Rack::Test::Methods

  def app
    CspNonceSpec::Application
  end

  let(:csp) { last_response.headers["content-security-policy"] }
  let(:header_nonce) { csp[/'nonce-([^']+)'/, 1] }
  let(:script_nonces) { last_response.body.scan(/<script[^>]*\snonce="([^"]*)"/).flatten }

  it "sends the nonce Rails stamped on the inline importmap and module scripts" do
    get "/page"

    expect(last_response.body).to include('type="importmap"', 'type="module"')
    expect(script_nonces).to eq([header_nonce, header_nonce])
    expect(csp).to eq("default-src 'self'; script-src 'self' 'nonce-#{header_nonce}'")
  end

  it "publishes the same nonce through csp_meta_tag, where Turbo reads it" do
    get "/page"

    expect(last_response.body).to include(%(<meta name="csp-nonce" content="#{header_nonce}"))
  end

  it "uses a new nonce for each request" do
    nonces = Array.new(2) do
      get "/page"
      last_response.headers["content-security-policy"][/'nonce-([^']+)'/, 1]
    end

    expect(nonces.uniq.size).to eq(2)
  end

  it "lets a controller replace the policy, nonce included" do
    get "/consent"

    expect(csp).to eq("script-src 'self' 'nonce-#{script_nonces.first}'; form-action 'self' https://client.example")
  end

  it "still sends a valid policy when no tag asked Rails for a nonce" do
    get "/without_tags"

    expect(header_nonce).to match(%r{\A[A-Za-z0-9+/]{22}==\z})
  end

  it "sends no CSP on a 304, whose cached body carries the earlier nonce" do
    get "/dated", {}, "HTTP_IF_MODIFIED_SINCE" => CspNonceSpec::PagesController::LAST_MODIFIED

    expect(last_response.status).to eq(304)
    expect(last_response.headers).not_to have_key("content-security-policy")
  end

  it "leaves no CSP from Rails on a response HeaderGuard sends none on" do
    get "/data"

    expect(last_response.headers).not_to have_key("content-security-policy")
    expect(last_response.headers["x-content-type-options"]).to eq("nosniff")
  end
end
