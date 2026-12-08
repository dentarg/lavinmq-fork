require "json"
require "openssl"
require "crypto/subtle"
require "../bool_channel"
require "../request_limiter"
require "./base_user"

module LavinMQ
  module Auth
    # Grants let a user request short-lived credentials whose permissions are
    # limited to one resource, e.g. a queue named by the requester. Grants are
    # defined per vhost, as parameters of the "grant" component. The
    # credentials they issue are kept in memory only.
    class Grants
      class Error < Exception; end

      class NotFound < Error; end

      class Forbidden < Error; end

      class InvalidResource < Error; end

      # The grant has issued as many live credentials for the resource as it may
      class ResourceLimitReached < Error; end

      # The grant has issued as many live credentials as it may
      class ActiveLimitReached < Error; end

      # The client has made as many requests to the grant as it may for now
      class RateLimited < Error
        getter retry_after : Time::Span

        def initialize(message : String, @retry_after : Time::Span)
          super(message)
        end
      end

      class Grant
        PLACEHOLDER        = "{resource}"
        DEFAULT_MAX_ACTIVE = 1000
        FIELDS             = {"user", "resource", "configure", "write", "read", "ttl", "max-per-resource", "max-active",
                              "ip-requests-per-minute"}

        getter vhost : String
        getter name : String
        getter value : JSON::Any
        getter user : String
        getter resource : Regex
        getter ttl : Time::Span
        getter max_per_resource : Int32?
        getter max_active : Int32
        # Counts requests by client, when the grant limits them
        getter request_limiter : RequestLimiter?
        @configure : String
        @write : String
        @read : String

        # Raises ArgumentError when the value is not a valid grant
        def self.validate!(value : JSON::Any) : Nil
          new("", "", value)
        end

        def initialize(@vhost, @name, @value)
          fields = value.as_h? || raise ArgumentError.new("A grant must be an object")
          unknown = fields.keys.reject { |k| FIELDS.includes?(k) }
          raise ArgumentError.new("Unknown grant fields: #{unknown.join(", ")}") unless unknown.empty?
          @user = string(fields, "user") || raise ArgumentError.new("A grant must have a 'user'")
          resource = string(fields, "resource") || raise ArgumentError.new("A grant must have a 'resource' pattern")
          @resource = Regex.new(resource)
          @configure = template(fields, "configure")
          @write = template(fields, "write")
          @read = template(fields, "read")
          @ttl = (positive_int(fields, "ttl") || raise ArgumentError.new("A grant must have a 'ttl'")).seconds
          @max_per_resource = positive_int(fields, "max-per-resource")
          @max_active = positive_int(fields, "max-active") || DEFAULT_MAX_ACTIVE
          @request_limiter = positive_int(fields, "ip-requests-per-minute").try { |limit| RequestLimiter.new(limit, 1.minute) }
        end

        # The permissions of credentials issued for the resource
        def permissions(resource : String) : BaseUser::Permissions
          escaped = Regex.escape(resource)
          {
            config: Regex.new(@configure.gsub(PLACEHOLDER, escaped)),
            read:   Regex.new(@read.gsub(PLACEHOLDER, escaped)),
            write:  Regex.new(@write.gsub(PLACEHOLDER, escaped)),
          }
        end

        private def string(fields, key) : String?
          return unless value = fields[key]?
          value.as_s? || raise ArgumentError.new("Grant field '#{key}' must be a string")
        end

        # A permission pattern, "^$" (nothing) when absent. Checked with a
        # sample resource so that an invalid pattern is refused up front.
        private def template(fields, key) : String
          pattern = string(fields, key) || "^$"
          Regex.new(pattern.gsub(PLACEHOLDER, "resource"))
          pattern
        end

        private def positive_int(fields, key) : Int32?
          return unless value = fields[key]?
          int = value.as_i64? || raise ArgumentError.new("Grant field '#{key}' must be an integer")
          raise ArgumentError.new("Grant field '#{key}' must be between 1 and #{Int32::MAX}") unless 1 <= int <= Int32::MAX
          int.to_i32
        end
      end

      # Credentials issued by a grant. Every connection that logs in with them
      # shares this object, and is closed when it expires or is revoked.
      class Credential
        getter grant : Grant
        getter resource : String
        getter username : String
        getter expires_at : Time
        getter permissions : Hash(String, BaseUser::Permissions)
        getter revoked = BoolChannel.new(false)
        @password_digest : Bytes

        def initialize(@grant, @resource, password : String, now : Time)
          @username = "#{grant.name}.#{Random::Secure.hex(8)}"
          @expires_at = now + grant.ttl
          @permissions = {grant.vhost => grant.permissions(resource)}
          @password_digest = Credential.digest(password.to_slice)
        end

        def self.digest(password : Bytes) : Bytes
          OpenSSL::Digest.new("SHA256").update(password).final
        end

        def valid_password?(password : Bytes) : Bool
          Crypto::Subtle.constant_time_compare(@password_digest, Credential.digest(password))
        end

        def expired?(now = Time.utc) : Bool
          now >= @expires_at
        end

        def lifetime : Time::Span
          {@expires_at - Time.utc, Time::Span.zero}.max
        end

        def revoked? : Bool
          @revoked.value
        end

        def revoke : Nil
          @revoked.set(true)
        end
      end

      @lock = Mutex.new
      @grants = Hash({String, String}, Grant).new
      @credentials = Hash(String, Credential).new # by username

      # Defines a grant, or replaces it. Replacing a grant with a different
      # definition revokes the credentials it has issued.
      def define(vhost : String, name : String, value : JSON::Any) : Nil
        grant = Grant.new(vhost, name, value)
        @lock.synchronize do
          if current = @grants[{vhost, name}]?
            return if current.value == value
            revoke_issued_by(current)
          end
          @grants[{vhost, name}] = grant
        end
      end

      # Deletes a grant and revokes the credentials it has issued
      def delete(vhost : String, name : String) : Nil
        @lock.synchronize do
          if grant = @grants.delete({vhost, name})
            revoke_issued_by(grant)
          end
        end
      end

      # Deletes the grants of a vhost and revokes the credentials they have issued
      def delete_all(vhost : String) : Nil
        @lock.synchronize do
          @grants.reject! do |(grant_vhost, _), grant|
            next false unless grant_vhost == vhost
            revoke_issued_by(grant)
            true
          end
        end
      end

      # Issues credentials for the resource, returning them with their password.
      # *client* is what the grant's request limit counts by, e.g. an IP address.
      def issue(vhost : String, name : String, requester : String, resource : String, client : String) : {Credential, String}
        @lock.synchronize do
          grant = @grants[{vhost, name}]? || raise NotFound.new("Grant '#{name}' does not exist in vhost '#{vhost}'")
          raise Forbidden.new("User '#{requester}' may not use grant '#{name}'") unless requester == grant.user
          if retry_after = grant.request_limiter.try(&.throttle(client))
            raise RateLimited.new("Too many requests to grant '#{name}', retry later", retry_after)
          end
          unless resource.matches_full?(grant.resource)
            raise InvalidResource.new("Resource does not match the grant's pattern")
          end

          now = Time.utc
          @credentials.reject! { |_, c| c.expired?(now) }
          active = for_resource = 0
          @credentials.each_value do |c|
            next unless c.grant.same?(grant)
            active += 1
            for_resource += 1 if c.resource == resource
          end
          if (max = grant.max_per_resource) && for_resource >= max
            raise ResourceLimitReached.new("Grant '#{name}' has issued #{max} credentials for this resource")
          end
          if active >= grant.max_active
            raise ActiveLimitReached.new("Grant '#{name}' has issued #{grant.max_active} credentials")
          end

          password = Random::Secure.urlsafe_base64(24)
          credential = Credential.new(grant, resource, password, now)
          @credentials[credential.username] = credential
          {credential, password}
        end
      end

      # The live credentials with this username and password
      def authenticate(username : String, password : Bytes) : Credential?
        credential = @lock.synchronize { @credentials[username]? }
        return unless credential
        return if credential.expired? || credential.revoked?
        credential if credential.valid_password?(password)
      end

      private def revoke_issued_by(grant : Grant) : Nil
        @credentials.reject! do |_, credential|
          next false unless credential.grant.same?(grant)
          credential.revoke
          true
        end
      end
    end
  end
end
