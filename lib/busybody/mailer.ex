defmodule Busybody.Mailer do
  use Swoosh.Mailer, otp_app: :busybody

  @doc """
  Whether an email can be sent. Swoosh's local mailbox, the default, exists only in development.
  """
  @spec configured?() :: boolean()
  def configured? do
    Application.get_env(:busybody, __MODULE__)[:adapter] != Swoosh.Adapters.Local or
      Application.get_env(:swoosh, :local, true)
  end
end
