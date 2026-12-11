defmodule SimpleJournalSystemWeb.Plugs.ApiAuth do
  @moduledoc """
  Authenticates API requests using `Authorization: Bearer <token>`.

  The token is an opaque session token stored in `users_tokens`. Browser
  sessions are intentionally not used for API authentication.
  """

  import Plug.Conn

  alias SimpleJournalSystem.Accounts
  alias SimpleJournalSystem.Accounts.Scope
  alias SimpleJournalSystemWeb.Api.Token

  def init(opts), do: opts

  def call(conn, _opts) do
    with ["Bearer " <> encoded] <- get_req_header(conn, "authorization"),
         {:ok, raw_token} <- Token.decode(encoded),
         {user, _inserted_at} when not is_nil(user) <-
           Accounts.get_user_by_session_token(raw_token) do
      conn
      |> assign(:current_scope, Scope.for_user(user))
      |> assign(:api_token, raw_token)
    else
      _ -> unauthorized(conn)
    end
  end

  defp unauthorized(conn) do
    conn
    |> put_resp_content_type("application/json")
    |> send_resp(
      401,
      Jason.encode!(%{
        error: "unauthorized",
        message: "Token tidak valid atau sudah kedaluwarsa."
      })
    )
    |> halt()
  end
end
