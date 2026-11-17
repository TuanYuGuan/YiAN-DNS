/*
 * Copyright (c) 2026 TunaYuGuan(王冠捷)
 * 易安云网联DNS网关系统(YiANDNS) is licensed under Mulan PSL v2.
 * You can use this software according to the terms and conditions of the Mulan PSL v2.
 * You may obtain a copy of Mulan PSL v2 at:
 *          http://license.coscl.org.cn/MulanPSL2
 * THIS SOFTWARE IS PROVIDED ON AN "AS IS" BASIS, WITHOUT WARRANTIES OF ANY KIND,
 * EITHER EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO NON-INFRINGEMENT,
 * MERCHANTABILITY OR FIT FOR A PARTICULAR PURPOSE.
 * See the Mulan PSL v2 for more details.
 */

package com.example.dns.proxy.secure;

import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLException;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.channels.ClosedChannelException;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SecureTransportLogTest {

    @Test
    void closedChannelIsRecognizedThroughCauseChain() {
        assertTrue(SecureTransportLog.isClosedChannel(new ClosedChannelException()));
        assertTrue(SecureTransportLog.isClosedChannel(
                new SSLException("write after close", new ClosedChannelException())));
        assertFalse(SecureTransportLog.isClosedChannel(new SSLException("handshake_failure")));
        assertFalse(SecureTransportLog.isClosedChannel(null));
    }

    @Test
    void tlsControlFrameFailureIsRecognizedThroughCauseChain() {
        assertTrue(SecureTransportLog.isTlsControlFrameFailure(
                new SSLException("failure when writing TLS control frames")));
        assertTrue(SecureTransportLog.isTlsControlFrameFailure(
                new SSLException("wrap", new IOException("Failure when writing TLS control frames"))));
        assertFalse(SecureTransportLog.isTlsControlFrameFailure(new SSLException("contract failure")));
    }

    @Test
    void closedChannelProducesNoWarning() {
        PrintStream originalErr = System.err;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        System.setErr(new PrintStream(captured, true, StandardCharsets.UTF_8));
        try {
            SecureTransportLog.connectionIssue("DoT", null, new ClosedChannelException());
            assertTrue(captured.toString(StandardCharsets.UTF_8).isEmpty(),
                    "ClosedChannelException 必须完全静默: " + captured);
        } finally {
            System.setErr(originalErr);
        }
    }
}