defmodule SimpleJournalSystemWeb.Router do
  use SimpleJournalSystemWeb, :router

  import SimpleJournalSystemWeb.UserAuth

  pipeline :browser do
    plug :accepts, ["html"]
    plug :fetch_session
    plug :fetch_live_flash
    plug :put_root_layout, html: {SimpleJournalSystemWeb.Layouts, :root}
    plug :protect_from_forgery
    plug :put_secure_browser_headers
    plug :fetch_current_scope_for_user
    plug SimpleJournalSystemWeb.Plugs.JournalResolver
  end

  pipeline :ojs_browser do
    plug :accepts, ["html"]
    plug :fetch_session
    plug :fetch_live_flash
    plug :put_root_layout, html: {SimpleJournalSystemWeb.OjsLayouts, :journal}
    plug :protect_from_forgery
    plug :put_secure_browser_headers
    plug :fetch_current_scope_for_user
  end

  pipeline :ojs_journal_guard do
    plug SimpleJournalSystemWeb.Plugs.OjsJournal
  end

  pipeline :rate_limit_login do
    plug SimpleJournalSystemWeb.Plugs.RateLimitLogin
  end

  pipeline :admin do
    plug :require_authenticated_user
    plug :require_admin
  end

  pipeline :author do
    plug :require_authenticated_user
    plug :require_author
  end

  pipeline :editor do
    plug :require_authenticated_user
    plug :require_editor
  end

  pipeline :reviewer do
    plug :require_authenticated_user
    plug :require_reviewer
  end

  pipeline :manager do
    plug :require_authenticated_user
    plug :require_manager
  end

  pipeline :assistant do
    plug :require_authenticated_user
    plug :require_assistant
  end

  pipeline :reader do
    plug :require_authenticated_user
    plug :require_reader
  end

  pipeline :api do
    plug :accepts, ["json"]
  end

  pipeline :api_auth do
    plug SimpleJournalSystemWeb.Plugs.ApiAuth
  end

  scope "/", SimpleJournalSystemWeb do
    pipe_through :browser

    get "/", PageController, :home
  end

  scope "/admin", SimpleJournalSystemWeb do
    pipe_through [:browser, :admin]

    live_session :admin_users,
      on_mount: [{SimpleJournalSystemWeb.UserAuth, :require_admin}] do
      live "/users", AdminLive.UsersLive, :index
    end

    get "/users/export", AdminController, :export_users
  end

  # Menggunakan live_session untuk rute LiveView Author agar aman di level WebSocket
  scope "/author", SimpleJournalSystemWeb do
    pipe_through [:browser, :author]

    live_session :author_area,
      on_mount: [{SimpleJournalSystemWeb.UserAuth, :require_authenticated}] do
      live "/", AuthorLive, :index
    end
  end

  # Area Editor
  scope "/editor", SimpleJournalSystemWeb do
    pipe_through [:browser, :editor]

    live_session :editor_area,
      on_mount: [{SimpleJournalSystemWeb.UserAuth, :require_editor}] do
      live "/", EditorLive, :index
    end
  end

  # Public JSON API. Browser and LiveView routes above are left untouched.
  scope "/api/v1", SimpleJournalSystemWeb.Api do
    pipe_through :api

    post "/register", AuthController, :register
    post "/login", AuthController, :login
  end

  scope "/api/v1", SimpleJournalSystemWeb.Api do
    pipe_through [:api, :api_auth]

    get "/me", AuthController, :me
    delete "/logout", AuthController, :logout
  end

  # Enable LiveDashboard and Swoosh mailbox preview in development
  if Application.compile_env(:simple_journal_system, :dev_routes) do
    import Phoenix.LiveDashboard.Router

    scope "/dev" do
      pipe_through :browser

      live_dashboard "/dashboard", metrics: SimpleJournalSystemWeb.Telemetry
      forward "/mailbox", Plug.Swoosh.MailboxPreview
    end
  end

  ## Authentication routes

  scope "/", SimpleJournalSystemWeb do
    pipe_through [:browser, :require_authenticated_user]

    live_session :require_authenticated_user,
      on_mount: [{SimpleJournalSystemWeb.UserAuth, :require_authenticated}] do
      live "/users/settings", UserLive.Settings, :edit
    end

    post "/users/update-password", UserSessionController, :update_password
  end

  scope "/", SimpleJournalSystemWeb do
    pipe_through [:browser]

    live_session :current_user,
      on_mount: [{SimpleJournalSystemWeb.UserAuth, :mount_current_scope}] do
      live "/users/register", UserLive.Registration, :new
      live "/users/log-in", UserLive.Login, :new
    end

    scope "/" do
      pipe_through [:rate_limit_login]
      post "/users/log-in", UserSessionController, :create
    end

    delete "/users/log-out", UserSessionController, :delete
  end

  # Journal switching routes
  scope "/", SimpleJournalSystemWeb do
    pipe_through [:browser, :require_authenticated_user]

    get "/journal/switch/:journal_id", JournalController, :switch
    get "/journal/list", JournalController, :list
  end

  # OJS pages ported from the anjay theme. This catch-all journal scope must
  # stay at the very bottom so it never shadows existing SJS routes.
  scope "/:journal_path", SimpleJournalSystemWeb do
    pipe_through [:ojs_browser, :ojs_journal_guard]

    get "/about/privacy", OjsJournalController, :privacy
  end

  # Dashboard OJS (wajib login).
  scope "/:journal_path", SimpleJournalSystemWeb do
    pipe_through [:ojs_browser, :ojs_journal_guard, :require_authenticated_user]

    get "/dashboard/mySubmissions", OjsDashboardController, :my_submissions

    get "/submission", OjsSubmissionController, :new
    post "/submission", OjsSubmissionController, :create
    get "/submission/wizard/:id", OjsSubmissionController, :wizard
    put "/submission/wizard/:id", OjsSubmissionController, :update
  end
end
