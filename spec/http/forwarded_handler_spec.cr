require "../spec_helper"

# The default user may only log in from loopback, which shows whether the
# address in X-Forwarded-For was taken as the client's
private def status_forwarded_for(http, forwarded_for : String) : Int32
  http.get("/api/whoami", HTTP::Headers{"X-Forwarded-For" => forwarded_for}).status_code
end

describe LavinMQ::HTTP::ForwardedHandler do
  it "ignores X-Forwarded-For when no proxy is trusted" do
    with_http_server do |http, _s|
      status_forwarded_for(http, "192.0.2.1").should eq 200
    end
  end

  it "ignores X-Forwarded-For from untrusted proxies" do
    LavinMQ::Config.instance.http_trusted_proxies = LavinMQ::IPMatcher.parse_list("10.0.0.0/8")
    with_http_server do |http, _s|
      status_forwarded_for(http, "192.0.2.1").should eq 200
    end
  end

  it "takes the last address that isn't a trusted proxy as the client's" do
    LavinMQ::Config.instance.http_trusted_proxies = LavinMQ::IPMatcher.parse_list("127.0.0.1, 10.0.0.0/8")
    with_http_server do |http, _s|
      status_forwarded_for(http, "192.0.2.1").should eq 401
      status_forwarded_for(http, "192.0.2.1, 10.0.0.1").should eq 401
      # A client can't pass as loopback by sending the header itself
      status_forwarded_for(http, "127.0.0.1, 192.0.2.1").should eq 401
      status_forwarded_for(http, "127.0.0.1").should eq 200
    end
  end

  it "keeps the proxy's address when the header is malformed" do
    LavinMQ::Config.instance.http_trusted_proxies = LavinMQ::IPMatcher.parse_list("127.0.0.1")
    with_http_server do |http, _s|
      status_forwarded_for(http, "unknown").should eq 200
      status_forwarded_for(http, "192.0.2.1, 192.0.2.2:1234").should eq 200
    end
  end
end
