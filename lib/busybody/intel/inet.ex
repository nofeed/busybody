defmodule Busybody.Intel.Inet do
  @moduledoc "The PostgreSQL `inet` type: an address such as 1.2.3.4 or a network such as 1.2.3.0/24."

  use Ecto.Type

  @impl true
  def type, do: :inet

  @impl true
  def cast(value) when is_binary(value) do
    {address, prefix} =
      case String.split(value, "/", parts: 2) do
        [address] -> {address, nil}
        [address, prefix] -> {address, Integer.parse(prefix)}
      end

    case {:inet.parse_strict_address(String.to_charlist(address)), prefix} do
      {{:ok, ip}, nil} -> {:ok, %Postgrex.INET{address: ip, netmask: nil}}
      {{:ok, ip}, {netmask, ""}} -> {:ok, %Postgrex.INET{address: ip, netmask: netmask}}
      _ -> :error
    end
  end

  def cast(%Postgrex.INET{} = inet), do: {:ok, inet}
  def cast(_value), do: :error

  @impl true
  def load(%Postgrex.INET{} = inet), do: {:ok, inet}

  @impl true
  def dump(%Postgrex.INET{} = inet), do: {:ok, inet}
  def dump(_value), do: :error
end
