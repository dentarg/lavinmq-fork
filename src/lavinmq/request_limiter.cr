require "socket"

module LavinMQ
  # Allows each key at most *limit* requests per *period*. The counts start
  # over every period, so only the keys seen in the current one are kept.
  class RequestLimiter
    @counts = Hash(String, Int32).new(0)
    @lock = Mutex.new

    def initialize(@limit : Int32, @period : Time::Span)
      @period_ends = Time.instant + @period
    end

    # Counts a request by *key*. Returns nil when it's within the limit,
    # otherwise how long until the key's requests are allowed again.
    def throttle(key : String) : Time::Span?
      @lock.synchronize do
        now = Time.instant
        if now >= @period_ends
          @counts.clear
          @period_ends = now + @period
        end
        return @period_ends - now if @counts[key] >= @limit
        @counts[key] += 1
        nil
      end
    end

    # The key a client's requests are counted by: its IP address, or for IPv6
    # its /64 network, as one host is usually given a whole /64
    def self.client_key(address : Socket::Address?) : String
      ip = address.as?(Socket::IPAddress) || return address.to_s
      fields = Socket::IPAddress.parse_v6_fields?(ip.address) || return ip.address
      if fields.first(5).all?(&.zero?) && fields[5] == 0xffff # IPv4-mapped, e.g. on a dual-stack listener
        return {fields[6] >> 8, fields[6] & 0xff, fields[7] >> 8, fields[7] & 0xff}.join('.')
      end
      "#{fields.first(4).join(':', &.to_s(16))}::/64"
    end
  end
end
