require "./base_user"
require "./expiring_user"
require "./grants"

module LavinMQ
  module Auth
    # A login with credentials issued by a grant, one per connection
    class GrantedUser < BaseUser
      include ExpiringUser

      getter name : String
      getter tags : Array(Tag) = Array(Tag).new(0)
      getter permissions : Hash(String, Permissions)
      getter credential : Grants::Credential
      @closed = Channel(Nil).new

      def initialize(@credential : Grants::Credential)
        @name = credential.username
        @permissions = credential.permissions
      end

      def on_expiration(&block : String ->)
        spawn(name: "GrantedUser#on_expiration") do
          select
          when @credential.revoked.when_true.receive
            block.call("credentials revoked")
          when timeout(@credential.lifetime)
            block.call("credentials expired")
          when @closed.receive?
          end
        end
      end

      def cleanup
        @closed.close
      end
    end
  end
end
