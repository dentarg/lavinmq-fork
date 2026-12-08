require "./spec_helper"

private QUEUE       = "app.#{"a" * 64}"
private OTHER_QUEUE = "app.#{"b" * 64}"

private def define_grant(s : LavinMQ::Server, name = "send", **fields)
  value = {
    "user"      => "bootstrap",
    "resource"  => "app\\.[0-9a-f]{64}",
    "configure" => "^{resource}$",
    "write"     => "^$|^{resource}$",
    "ttl"       => 3600,
  }.merge(fields.to_h.transform_keys(&.to_s.gsub('_', '-')))
  s.vhosts["/"].add_parameter(LavinMQ::Parameter.new("grant", name, JSON.parse(value.to_json)))
end

private def request_credentials(http, resource = QUEUE, grant = "send", login = "bootstrap:pw", forwarded_for = nil)
  headers = HTTP::Headers{"Authorization" => "Basic #{Base64.strict_encode(login)}"}
  headers["X-Forwarded-For"] = forwarded_for if forwarded_for
  http.post("/api/grants/%2F/#{grant}", headers: headers, body: {resource: resource}.to_json)
end

# Connects with the credentials in a successful grant response
private def connect(s : LavinMQ::Server, response) : AMQP::Client::Connection
  response.status_code.should eq 201
  body = JSON.parse(response.body)
  AMQP::Client.new(port: amqp_port(s), user: body["username"].as_s, password: body["password"].as_s).connect
end

private def close_reason(conn : AMQP::Client::Connection) : Channel(String)
  reasons = Channel(String).new(1)
  conn.on_close { |_code, reason| reasons.send(reason) }
  reasons
end

describe LavinMQ::Auth::Grants do
  it "issues credentials that can only use the requested resource" do
    with_http_server do |http, s|
      s.users.create("bootstrap", "pw")
      define_grant(s)
      response = request_credentials(http)
      body = JSON.parse(response.body)
      body["vhost"].should eq "/"
      (Time.parse_rfc3339(body["expires_at"].as_s) - (Time.utc + 1.hour)).abs.should be < 1.minute
      response.headers["Cache-Control"].should eq "no-store"

      conn = connect(s, response)
      ch = conn.channel
      q = ch.queue(QUEUE)
      ch.basic_publish_confirm("hello", "", QUEUE).should be_true
      s.vhosts["/"].queue?(QUEUE).try(&.message_count).should eq 1
      expect_raises(AMQP::Client::Channel::ClosedException, /ACCESS_REFUSED/) do
        q.subscribe { }
      end
      expect_raises(AMQP::Client::Channel::ClosedException, /ACCESS_REFUSED/) do
        conn.channel.queue(OTHER_QUEUE)
      end
      # The default exchange would otherwise route to any queue
      s.vhosts["/"].declare_queue(OTHER_QUEUE, durable: false, auto_delete: false)
      expect_raises(AMQP::Client::Channel::ClosedException, /ACCESS_REFUSED/) do
        conn.channel.basic_publish_confirm("hello", "", OTHER_QUEUE)
      end
      s.vhosts["/"].queue?(OTHER_QUEUE).try(&.message_count).should eq 0
      conn.close
    end
  end

  it "refuses requests it can't serve" do
    with_http_server do |http, s|
      s.users.create("bootstrap", "pw")
      s.users.create("other", "pw")
      define_grant(s)
      http.post("/api/grants/%2F/send", headers: HTTP::Headers{"Authorization" => ""},
        body: {resource: QUEUE}.to_json).status_code.should eq 401
      request_credentials(http, login: "bootstrap:wrong").status_code.should eq 401
      request_credentials(http, login: "other:pw").status_code.should eq 403
      request_credentials(http, grant: "missing").status_code.should eq 404
      request_credentials(http, resource: "app.queue").status_code.should eq 400
      request_credentials(http, resource: "x#{QUEUE}").status_code.should eq 400
      headers = HTTP::Headers{"Authorization" => "Basic #{Base64.strict_encode("bootstrap:pw")}"}
      http.post("/api/grants/%2F/send", headers: headers, body: "{}").status_code.should eq 400
    end
  end

  it "limits credentials per resource and in total" do
    with_http_server do |http, s|
      s.users.create("bootstrap", "pw")
      define_grant(s, max_per_resource: 1, max_active: 2)
      request_credentials(http).status_code.should eq 201
      request_credentials(http).status_code.should eq 409
      request_credentials(http, resource: OTHER_QUEUE).status_code.should eq 201
      request_credentials(http, resource: "app.#{"c" * 64}").status_code.should eq 429
    end
  end

  it "limits requests per client IP address" do
    LavinMQ::Config.instance.http_trusted_proxies = LavinMQ::IPMatcher.parse_list("127.0.0.1")
    with_http_server do |http, s|
      s.users.create("bootstrap", "pw")
      define_grant(s, ip_requests_per_minute: 2)
      request_credentials(http, forwarded_for: "192.0.2.1").status_code.should eq 201
      # Refused requests count too
      request_credentials(http, resource: "app.queue", forwarded_for: "192.0.2.1").status_code.should eq 400
      response = request_credentials(http, forwarded_for: "192.0.2.1")
      response.status_code.should eq 429
      response.headers["Retry-After"].to_i.should be_close(60, 1)
      response.headers["Access-Control-Expose-Headers"].should eq "Retry-After"
      request_credentials(http, forwarded_for: "192.0.2.2").status_code.should eq 201
    end
  end

  it "closes connections and refuses logins when the credentials expire" do
    with_http_server do |http, s|
      s.users.create("bootstrap", "pw")
      define_grant(s, ttl: 1, max_per_resource: 1)
      response = request_credentials(http)
      conn = connect(s, response)
      reasons = close_reason(conn)
      select
      when reason = reasons.receive
        reason.should eq "CONNECTION_FORCED - credentials expired"
      when timeout(5.seconds)
        fail "connection not closed when the credentials expired"
      end
      expect_raises(AMQP::Client::Connection::ClosedException) { connect(s, response) }
      # Expired credentials no longer count against the limits
      request_credentials(http).status_code.should eq 201
    end
  end

  it "revokes credentials when the grant changes or is deleted" do
    with_http_server do |http, s|
      s.users.create("bootstrap", "pw")
      define_grant(s)
      response = request_credentials(http)
      conn = connect(s, response)
      reasons = close_reason(conn)

      define_grant(s) # unchanged
      conn.closed?.should be_false

      define_grant(s, ttl: 60)
      select
      when reason = reasons.receive
        reason.should eq "CONNECTION_FORCED - credentials revoked"
      when timeout(5.seconds)
        fail "connection not closed when the grant changed"
      end
      expect_raises(AMQP::Client::Connection::ClosedException) { connect(s, response) }

      conn = connect(s, request_credentials(http))
      reasons = close_reason(conn)
      s.vhosts["/"].delete_parameter("grant", "send")
      select
      when reasons.receive
      when timeout(5.seconds)
        fail "connection not closed when the grant was deleted"
      end
      request_credentials(http).status_code.should eq 404
    end
  end

  it "answers cross-origin requests from any page" do
    with_http_server do |http, s|
      s.users.create("bootstrap", "pw")
      define_grant(s)
      preflight = http.exec(HTTP::Request.new("OPTIONS", "/api/grants/%2F/send",
        HTTP::Headers{"Origin" => "https://example.com", "Access-Control-Request-Method" => "POST"}))
      preflight.status_code.should eq 204
      preflight.headers["Access-Control-Allow-Origin"].should eq "*"
      preflight.headers["Access-Control-Allow-Methods"].should eq "POST"
      preflight.headers["Access-Control-Allow-Headers"].should eq "Authorization, Content-Type"
      request_credentials(http).headers["Access-Control-Allow-Origin"].should eq "*"
      request_credentials(http, login: "bootstrap:wrong").headers["Access-Control-Allow-Origin"].should eq "*"
    end
  end

  it "doesn't let issued credentials use the HTTP API" do
    with_http_server do |http, s|
      s.users.create("bootstrap", "pw")
      define_grant(s)
      body = JSON.parse(request_credentials(http).body)
      login = "#{body["username"]}:#{body["password"]}"
      http.get("/api/overview", HTTP::Headers{"Authorization" => "Basic #{Base64.strict_encode(login)}"})
        .status_code.should eq 401
    end
  end

  describe "parameters API" do
    it "lets only administrators define and delete grants" do
      with_http_server do |http, s|
        s.users.create("policymaker", "pw", [LavinMQ::Tag::PolicyMaker])
        s.users.add_permission("policymaker", "/", /.*/, /.*/, /.*/)
        policymaker = HTTP::Headers{"Authorization" => "Basic #{Base64.strict_encode("policymaker:pw")}"}
        body = {value: {user: "bootstrap", resource: ".*", configure: ".*", ttl: 60}}.to_json
        http.put("/api/parameters/grant/%2F/send", policymaker, body).status_code.should eq 403
        http.put("/api/parameters/grant/%2F/send", body: body).status_code.should eq 201
        http.delete("/api/parameters/grant/%2F/send", policymaker).status_code.should eq 403
        http.delete("/api/parameters/grant/%2F/send").status_code.should eq 204
      end
    end

    it "refuses invalid grants" do
      with_http_server do |http, _s|
        [
          {resource: ".*", ttl: 60},
          {user: "bootstrap", ttl: 60},
          {user: "bootstrap", resource: ".*"},
          {user: "bootstrap", resource: ".*", ttl: 0},
          {user: "bootstrap", resource: "(", ttl: 60},
          {user: "bootstrap", resource: ".*", configure: "{resource}(", ttl: 60},
          {user: "bootstrap", resource: ".*", ttl: 60, max_per_resource: 1},
          {user: "bootstrap", resource: ".*", ttl: 60, "ip-requests-per-minute": 0},
        ].each do |value|
          response = http.put("/api/parameters/grant/%2F/send", body: {value: value}.to_json)
          response.status_code.should eq 400
        end
      end
    end
  end
end
