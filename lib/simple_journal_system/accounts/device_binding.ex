defmodule SimpleJournalSystem.Accounts.DeviceBinding do
  use Ecto.Schema
  import Ecto.Changeset

  schema "device_bindings" do
    field :device_id, :string
    field :email, :string

    belongs_to :user, SimpleJournalSystem.Accounts.User,
      foreign_key: :user_id,
      references: :user_id

    timestamps(type: :utc_datetime)
  end

  def changeset(binding, attrs) do
    binding
    |> cast(attrs, [:device_id, :email])
    |> validate_required([:device_id])
    |> unique_constraint(:device_id)
  end
end
