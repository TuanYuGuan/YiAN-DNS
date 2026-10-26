package com.example.dns.logging;

import java.io.IOException;

public interface QueryLogWriter extends AutoCloseable {

    void append(QueryLogEntry entry);

    void flush() throws IOException;

    @Override
    void close() throws IOException;
}