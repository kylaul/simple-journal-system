defmodule SimpleJournalSystem.Accounts.User do
  use Ecto.Schema
  import Ecto.Changeset

  @primary_key {:user_id, :id, autogenerate: true}
  @derive {Phoenix.Param, key: :user_id}

  schema "users" do
    field :username, :string
    field :hashed_password, :string, source: :password
    field :email, :string
    field :locales, :string, default: "[]"

    has_many :user_user_groups,
             SimpleJournalSystem.Accounts.UserUserGroup,
             foreign_key: :user_id

    field :url, :string
    field :phone, :string
    field :mailing_address, :string
    field :billing_address, :string
    field :country, :string
    field :gossip, :string
    field :date_last_email, :naive_datetime
    field :date_registered, :naive_datetime
    field :date_validated, :naive_datetime

    # === Virtual fields untuk kompatibilitas dengan phx.gen.auth ===
    field :confirmed_at, :naive_datetime, virtual: true
    field :inserted_at, :naive_datetime, virtual: true
    field :updated_at, :naive_datetime, virtual: true
    # BARU
    field :authenticated_at, :naive_datetime, virtual: true

    field :date_last_login, :naive_datetime
    field :must_change_password, :integer
    field :disabled, :integer
    field :inline_help, :integer
    field :auth_id, :integer
    field :auth_str, :string
    field :disabled_reason, :string
    field :remember_token, :string

    # === Virtual fields untuk registration ===
    field :password, :string, virtual: true
    field :password_confirmation, :string, virtual: true
  end

  def changeset(user, attrs) do
    user
    |> cast(attrs, [
      :username,
      :hashed_password,
      :email,
      :url,
      :phone,
      :mailing_address,
      :billing_address,
      :country,
      :locales,
      :gossip,
      :date_last_email,
      :date_registered,
      :date_validated,
      :date_last_login,
      :must_change_password,
      :auth_id,
      :auth_str,
      :disabled,
      :disabled_reason,
      :inline_help,
      :remember_token
    ])
    |> validate_required([:username, :email])
    |> put_unique_constraints()
  end

  def registration_changeset(user, attrs) do
    user
    |> cast(attrs, [:username, :email, :password, :password_confirmation, :country])
    |> validate_required([:username, :email, :password])
    |> validate_length(:username, min: 3, max: 32)
    |> validate_format(:email, ~r/^[^\s@]+@[^\s@]+\.[^\s@]+$/,
      message: "format email tidak valid"
    )
    |> validate_confirmation(:password, message: "tidak sama dengan password")
    |> validate_length(:password, min: 6)
    |> put_unique_constraints()
    |> put_password_hash()
    |> put_default_values()
  end

  defp put_unique_constraints(changeset) do
    changeset
    |> unique_constraint(:username, name: :users_username)
    |> unique_constraint(:username, name: :users_username_unique)
    |> unique_constraint(:email, name: :users_email)
    |> unique_constraint(:email, name: :users_email_unique)
  end

  defp put_password_hash(
         %Ecto.Changeset{valid?: true, changes: %{password: password}} = changeset
       ) do
    change(changeset, hashed_password: Bcrypt.hash_pwd_salt(password))
  end

  defp put_password_hash(changeset), do: changeset

  defp put_default_values(changeset) do
    now = NaiveDateTime.utc_now() |> NaiveDateTime.truncate(:second)

    changeset
    |> change(%{
      date_registered: now,
      disabled: 0,
      inline_help: 1
    })
  end

  @doc """
  Changeset untuk ganti password. Opsi `hash_password: false` dipakai untuk
  validasi di form (tanpa hashing).
  """
  def password_changeset(user, attrs, opts \\ []) do
    user
    |> cast(attrs, [:password, :password_confirmation])
    |> validate_required([:password])
    |> validate_length(:password, min: 6)
    |> validate_confirmation(:password, message: "tidak sama dengan password")
    |> maybe_put_password_hash(opts)
  end

  defp maybe_put_password_hash(changeset, opts) do
    if Keyword.get(opts, :hash_password, true) do
      put_password_hash(changeset)
    else
      changeset
    end
  end

  @doc """
  Menambahkan error kalau password saat ini salah.
  """
  def validate_current_password(changeset, password) do
    if valid_password?(changeset.data, password) do
      changeset
    else
      add_error(changeset, :current_password, "is not valid")
    end
  end

  defp valid_password?(%__MODULE__{hashed_password: hash}, password)
       when is_binary(hash) and is_binary(password) and byte_size(password) > 0 do
    String.starts_with?(hash, "$2") and Bcrypt.verify_pass(password, hash)
  end

  defp valid_password?(_user, _password), do: false
end
