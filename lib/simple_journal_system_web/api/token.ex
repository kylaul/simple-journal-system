defmodule SimpleJournalSystemWeb.Api.Token do
  @moduledoc """
  Encodes and decodes opaque API session tokens.

  Tokens are stored as raw bytes in `users_tokens` and exposed to API clients
  as Base64 URL-safe strings without padding.
  """

  def encode(token) when is_binary(token) do
    Base.url_encode64(token, padding: false)
  end

  def decode(encoded) when is_binary(encoded) do
    case Base.url_decode64(encoded, padding: false) do
      {:ok, token} -> {:ok, token}
      :error -> :error
    end
  end

  def decode(_encoded), do: :error
end
