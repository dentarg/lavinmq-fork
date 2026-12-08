require "../controller"
require "../handler/auth_handler"
require "../../auth/grants"

module LavinMQ
  module HTTP
    # Issues credentials from grants. Mounted before RequireUserHandler: the
    # requester is often a user without tags, who can't use the rest of the
    # API, and browsers send CORS preflight requests without credentials.
    class GrantsController < Controller
      private def register_routes
        options "/api/grants/:vhost/:name" do |context, _params|
          allow_cross_origin(context)
          context.response.headers["Access-Control-Allow-Methods"] = "POST"
          context.response.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type"
          context.response.headers["Access-Control-Max-Age"] = "86400"
          context.response.status_code = 204
          context
        end

        post "/api/grants/:vhost/:name" do |context, params|
          allow_cross_origin(context)
          context.response.content_type = "application/json"
          context.response.headers["Cache-Control"] = "no-store"
          issue(context, params["vhost"], params["name"])
        end
      end

      # Any page may request credentials: it has to log in with the
      # requester's credentials, and no cookies are accepted.
      private def allow_cross_origin(context)
        context.response.headers["Access-Control-Allow-Origin"] = "*"
      end

      private def issue(context, vhost : String, name : String)
        requester = requester(context)
        resource = parse_body(context)["resource"]?.try(&.as_s?)
        bad_request(context, "Field 'resource' must be a string") unless resource
        client = RequestLimiter.client_key(context.request.remote_address)
        credential, password = @server.users.grants.issue(vhost, name, requester.name, resource, client)
        Log.info { "user=#{requester.name} grant=#{name} vhost=#{vhost} issued username=#{credential.username}" }
        context.response.status_code = 201
        {
          username:   credential.username,
          password:   password,
          vhost:      vhost,
          expires_at: credential.expires_at,
        }.to_json(context.response.output)
        context
      rescue ex : Auth::Grants::NotFound
        not_found(context, ex.message.to_s)
      rescue ex : Auth::Grants::Forbidden
        access_refused(context, ex.message.to_s)
      rescue ex : Auth::Grants::InvalidResource
        bad_request(context, ex.message)
      rescue ex : Auth::Grants::ResourceLimitReached
        halt(context, 409, {error: "conflict", reason: ex.message.to_s})
      rescue ex : Auth::Grants::ActiveLimitReached
        halt(context, 429, {error: "too_many_requests", reason: ex.message.to_s})
      rescue ex : Auth::Grants::RateLimited
        context.response.headers["Retry-After"] = ex.retry_after.total_seconds.ceil.to_i.to_s
        context.response.headers["Access-Control-Expose-Headers"] = "Retry-After"
        halt(context, 429, {error: "too_many_requests", reason: ex.message.to_s})
      end

      private def requester(context) : Auth::BaseUser
        if credentials = AuthHandler.basic_credentials(context.request)
          username, password = credentials
          auth_context = Auth::Context.new(username, password.to_slice, context.request.remote_address)
          if user = @server.authenticator.authenticate(auth_context)
            return user
          end
        end
        halt(context, 401, {error: "not_authorized", reason: "Login failed"})
      end
    end
  end
end
