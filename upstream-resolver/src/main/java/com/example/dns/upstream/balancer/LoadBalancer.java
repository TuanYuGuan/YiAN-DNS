package com.example.dns.upstream.balancer;

import com.example.dns.upstream.Upstream;

public interface LoadBalancer {

    Upstream select();
}