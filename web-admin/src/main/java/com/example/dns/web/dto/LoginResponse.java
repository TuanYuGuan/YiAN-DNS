package com.example.dns.web.dto;

public record LoginResponse(String token, String username, long expiresAtEpochMs) {
}