package com.example.dns.config;

import java.io.IOException;

public class ConfigFormatException extends IOException {

    public ConfigFormatException(String message) {
        super(message);
    }

    public ConfigFormatException(String message, Throwable cause) {
        super(message, cause);
    }
}