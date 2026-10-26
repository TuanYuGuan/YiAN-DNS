package com.example.dns.config;

import java.io.IOException;

public interface ConfigLoader {

    DnsConfig load() throws IOException;
}