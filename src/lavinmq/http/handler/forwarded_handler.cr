require "http/server/handler"
require "../../config"

module LavinMQ
  module HTTP
    # Takes the client's address from X-Forwarded-For when the request comes
    # from a trusted proxy, so that logins, connections and rate limits see
    # the client rather than the proxy. The client is the last address in the
    # header that isn't a trusted proxy: addresses before it may come from the
    # client itself.
    class ForwardedHandler
      include ::HTTP::Handler

      def call(context)
        trusted = Config.instance.http_trusted_proxies # read once, it can be replaced by a reload
        if (peer = context.request.remote_address.as?(Socket::IPAddress)) && trusted?(trusted, peer.address)
          if client = forwarded_client(context.request.headers, trusted)
            context.request.remote_address = client
          end
        end
        call_next(context)
      end

      private def forwarded_client(headers, trusted) : Socket::IPAddress?
        return unless values = headers.get?("X-Forwarded-For")
        values.flat_map(&.split(',')).reverse_each do |entry|
          address = entry.strip
          return unless Socket::IPAddress.valid?(address)
          return Socket::IPAddress.new(address, 0) unless trusted?(trusted, address)
        end
      end

      private def trusted?(trusted : Array(IPMatcher), address : String) : Bool
        trusted.any?(&.matches?(address))
      end
    end
  end
end
