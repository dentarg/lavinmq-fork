module LavinMQ
  module Auth
    # A user whose credentials end. A connection calls #on_expiration when it
    # opens, to be closed when they end, and #cleanup when it closes. The
    # block is called with the reason to give the client.
    module ExpiringUser
      abstract def on_expiration(&block : String ->)
      abstract def cleanup
    end
  end
end
