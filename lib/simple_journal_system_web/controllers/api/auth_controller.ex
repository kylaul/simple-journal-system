defmodule SimpleJournalSystemWeb.Api.AuthController do
  use SimpleJournalSystemWeb, :controller

  alias SimpleJournalSystem.Accounts
  alias SimpleJournalSystemWeb.Api.Token

  def register(conn, params) do
    case Accounts.register_api_user(params) do
      {:ok, %{user: user, token: token, journal: journal}} ->
        conn
        |> put_status(:created)
        |> json(auth_payload(user, token, journal.primary_locale || "en"))

      {:error, %Ecto.Changeset{} = changeset} ->
        error_response(conn, :unprocessable_entity, changeset_errors(changeset))

      {:error, reason} ->
        error_response(conn, status_for(reason), %{error: error_message(reason)})
    end
  end

  def login(conn, params) do
    login = params["login"] || params["email"] || params["username"]
    password = params["password"]

    cond do
      not is_binary(login) or login == "" or not is_binary(password) or password == "" ->
        error_response(conn, :unprocessable_entity, %{
          error: "login dan password wajib diisi."
        })

      user = Accounts.get_user_by_email_and_password(login, password) ->
        login_with_device(conn, user, params["device_id"])

      true ->
        error_response(conn, :unauthorized, %{error: "Email/username atau password salah."})
    end
  end

  def me(conn, params) do
    user = conn.assigns.current_scope.user
    locale = normalize_locale(params["locale"])

    json(conn, %{
      user: user_payload(user, locale),
      roles: roles_payload(user)
    })
  end

  def logout(conn, _params) do
    token = conn.assigns.api_token
    Accounts.delete_user_session_token(token)

    json(conn, %{message: "Logged out successfully."})
  end

  defp login_with_device(conn, user, device_id) do
    case bind_device(user, device_id) do
      {:ok, _binding} ->
        token = Accounts.generate_user_session_token(user)
        json(conn, auth_payload(user, token, normalize_locale(nil)))

      {:error, %Ecto.Changeset{} = changeset} ->
        error_response(conn, :unprocessable_entity, changeset_errors(changeset))

      {:error, reason} ->
        error_response(conn, status_for(reason), %{error: error_message(reason)})
    end
  end

  defp bind_device(_user, nil), do: {:ok, nil}

  defp bind_device(user, device_id) when is_binary(device_id) do
    case String.trim(device_id) do
      "" -> {:ok, nil}
      value -> Accounts.bind_device(user, value)
    end
  end

  defp bind_device(_user, _device_id), do: {:ok, nil}

  defp auth_payload(user, token, locale) do
    %{
      token: Token.encode(token),
      token_type: "Bearer",
      user: user_payload(user, locale),
      roles: roles_payload(user)
    }
  end

  defp user_payload(user, locale) do
    profile = Accounts.get_api_profile(user, locale)

    %{
      id: user.user_id,
      username: user.username,
      email: user.email,
      given_name: profile.given_name,
      family_name: profile.family_name,
      affiliation: profile.affiliation,
      country: profile.country,
      date_registered: user.date_registered,
      disabled: user.disabled
    }
  end

  defp roles_payload(user) do
    user.user_id
    |> Accounts.list_user_roles()
    |> Enum.map(fn role ->
      %{
        journal_id: role.journal_id,
        journal_path: role.journal_path,
        role_id: role.role_id,
        role_name: role.role_name,
        group_id: role.group_id,
        is_default: role.is_default
      }
    end)
  end

  defp normalize_locale(locale) when is_binary(locale) and locale != "", do: locale
  defp normalize_locale(_locale), do: "en"

  defp status_for(:journal_not_found), do: :not_found
  defp status_for(:device_already_bound), do: :forbidden
  defp status_for(_reason), do: :unprocessable_entity

  defp error_message(:journal_required), do: "journal_path wajib diisi."
  defp error_message(:journal_not_found), do: "Jurnal tidak ditemukan atau tidak aktif."

  defp error_message(:self_registration_not_permitted),
    do: "Registrasi mandiri tidak diizinkan untuk jurnal ini."

  defp error_message(:device_id_required), do: "device_id wajib diisi."
  defp error_message(:device_already_bound), do: "Device ID sudah terikat ke akun lain."
  defp error_message(:device_binding_failed), do: "Device ID gagal diikat."
  defp error_message(_reason), do: "Permintaan tidak dapat diproses."

  defp changeset_errors(changeset) do
    Ecto.Changeset.traverse_errors(changeset, fn {message, opts} ->
      Enum.reduce(opts, message, fn {key, value}, acc ->
        String.replace(acc, "%{#{key}}", to_string(value))
      end)
    end)
  end

  defp error_response(conn, status, body) do
    conn
    |> put_status(status)
    |> json(body)
  end
end
