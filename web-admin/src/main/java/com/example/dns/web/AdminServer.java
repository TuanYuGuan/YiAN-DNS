package com.example.dns.web;

import java.io.IOException;

public interface AdminServer {

    void start() throws IOException;

    void stop();
}