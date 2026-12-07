require "../authenticator"
require "../granted_user"
require "../grants"

module LavinMQ
  module Auth
    # Authenticates with credentials issued by grants
    class GrantAuthenticator < Authenticator
      def initialize(@grants : Grants)
      end

      def authenticate(context : Context) : GrantedUser?
        if credential = @grants.authenticate(context.username, context.password)
          GrantedUser.new(credential)
        end
      end

      def cleanup
      end
    end
  end
end
