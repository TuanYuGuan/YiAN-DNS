package com.example.dns.plugin;

import java.util.List;

public interface DnsUpstreamProvider extends DnsPlugin {

    List<UpstreamServer> upstreams();
}