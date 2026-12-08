require "./spec_helper"
require "../src/lavinmq/request_limiter"

describe LavinMQ::RequestLimiter do
  it "allows each key the limit per period" do
    limiter = LavinMQ::RequestLimiter.new(2, 100.milliseconds)
    2.times { limiter.throttle("a").should be_nil }
    retry_after = limiter.throttle("a").should_not be_nil
    retry_after.should be <= 100.milliseconds
    limiter.throttle("b").should be_nil
    sleep retry_after
    limiter.throttle("a").should be_nil
  end

  describe ".client_key" do
    it "counts IPv4 clients by address" do
      key(Socket::IPAddress.new("192.0.2.1", 1234)).should eq "192.0.2.1"
    end

    it "counts IPv6 clients by /64 network" do
      key(Socket::IPAddress.new("2001:db8::1", 1234)).should eq "2001:db8:0:0::/64"
      key(Socket::IPAddress.new("2001:db8::ffff:1", 1234)).should eq "2001:db8:0:0::/64"
      key(Socket::IPAddress.new("2001:db8:0:1::1", 1234)).should eq "2001:db8:0:1::/64"
    end

    it "counts IPv4-mapped IPv6 clients by IPv4 address" do
      key(Socket::IPAddress.new("::ffff:192.0.2.1", 1234)).should eq "192.0.2.1"
    end

    it "counts other clients by their address" do
      key(Socket::UNIXAddress.new("/tmp/http.sock")).should eq "/tmp/http.sock"
    end
  end
end

private def key(address)
  LavinMQ::RequestLimiter.client_key(address)
end
