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

package com.example.dns.web.http;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Locale;

/**
 * 最小 multipart/form-data 解析器（仅取第一个文件 part），不引入第三方框架。
 *
 * <p>JDK HttpServer 不自带 multipart 支持；本类只做 Zone 文件上传所需的最小实现：</p>
 * <ul>
 *   <li>只接受 {@code multipart/form-data}，boundary 长度 1..70；</li>
 *   <li>整体读取上限 {@code maxContentBytes + 64 KiB}，防止超大请求打爆内存；</li>
 *   <li>文件内容按 ISO-8859-1 与原始字节一一对应，避免二进制截断；</li>
 *   <li>只返回第一个带 {@code filename} 的 part，其余字段忽略。</li>
 * </ul>
 *
 * <p>文件名安全（路径穿越、后缀、字符集）由调用方 {@code ZoneController} 负责。</p>
 */
public final class MultipartParser {

    private static final int HEADER_SLACK_BYTES = 64 * 1024;
    private static final byte[] CRLF = {'\r', '\n'};

    private MultipartParser() {
    }

    /**
     * 解析 multipart 请求体中的第一个文件。
     *
     * @param in              请求体
     * @param contentType     Content-Type 头
     * @param maxContentBytes 文件内容上限（不含 multipart 头开销）
     * @return 文件名与内容
     * @throws PayloadTooLargeException 请求体或文件内容超限
     * @throws IllegalArgumentException Content-Type/boundary/part 格式非法
     * @throws IOException              读取失败
     */
    public static FilePart parseFile(InputStream in, String contentType, int maxContentBytes)
            throws IOException {
        String boundary = extractBoundary(contentType);
        byte[] body = readAll(in, maxContentBytes + HEADER_SLACK_BYTES);
        String text = new String(body, StandardCharsets.ISO_8859_1);
        String delimiter = "--" + boundary;
        int cursor = text.indexOf(delimiter);
        while (cursor >= 0) {
            int partStart = cursor + delimiter.length();
            if (text.startsWith("--", partStart)) {
                break; // 结束分隔符
            }
            if (text.startsWith("\r\n", partStart)) {
                partStart += CRLF.length;
            }
            int headerEnd = text.indexOf("\r\n\r\n", partStart);
            if (headerEnd < 0) {
                break;
            }
            int next = text.indexOf(delimiter, headerEnd + 4);
            if (next < 0) {
                break;
            }
            String headers = text.substring(partStart, headerEnd);
            String filename = extractFilename(headers);
            if (filename != null) {
                int contentStart = headerEnd + 4;
                int contentEnd = next;
                if (contentEnd >= contentStart + CRLF.length
                        && text.charAt(contentEnd - 2) == '\r'
                        && text.charAt(contentEnd - 1) == '\n') {
                    contentEnd -= CRLF.length;
                }
                if (contentEnd - contentStart > maxContentBytes) {
                    throw new PayloadTooLargeException(
                            "文件超过 " + maxContentBytes + " 字节上限");
                }
                return new FilePart(filename,
                        Arrays.copyOfRange(body, contentStart, contentEnd));
            }
            cursor = next;
        }
        throw new IllegalArgumentException("multipart 中未找到文件字段");
    }

    private static String extractBoundary(String contentType) {
        if (contentType == null
                || !contentType.toLowerCase(Locale.ROOT).startsWith("multipart/form-data")) {
            throw new IllegalArgumentException("Content-Type 必须为 multipart/form-data");
        }
        int index = contentType.toLowerCase(Locale.ROOT).indexOf("boundary=");
        if (index < 0) {
            throw new IllegalArgumentException("multipart 缺少 boundary");
        }
        String boundary = contentType.substring(index + "boundary=".length()).trim();
        int semicolon = boundary.indexOf(';');
        if (semicolon >= 0) {
            boundary = boundary.substring(0, semicolon).trim();
        }
        if (boundary.length() >= 2 && boundary.startsWith("\"") && boundary.endsWith("\"")) {
            boundary = boundary.substring(1, boundary.length() - 1);
        }
        if (boundary.isEmpty() || boundary.length() > 70) {
            throw new IllegalArgumentException("multipart boundary 非法");
        }
        return boundary;
    }

    private static String extractFilename(String headers) {
        for (String line : headers.split("\r\n")) {
            String lower = line.toLowerCase(Locale.ROOT);
            if (!lower.startsWith("content-disposition:")) {
                continue;
            }
            int index = lower.indexOf("filename=");
            if (index < 0) {
                continue;
            }
            String value = line.substring(index + "filename=".length()).trim();
            if (value.startsWith("\"")) {
                int end = value.indexOf('"', 1);
                return end > 1 ? value.substring(1, end) : null;
            }
            int semicolon = value.indexOf(';');
            return (semicolon >= 0 ? value.substring(0, semicolon) : value).trim();
        }
        return null;
    }

    private static byte[] readAll(InputStream in, int limit) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[8192];
        int total = 0;
        int read;
        while ((read = in.read(buffer)) != -1) {
            total += read;
            if (total > limit) {
                throw new PayloadTooLargeException("上传请求超过 " + limit + " 字节上限");
            }
            out.write(buffer, 0, read);
        }
        return out.toByteArray();
    }

    /** 上传文件 part。 */
    public record FilePart(String filename, byte[] content) {

        public FilePart {
            content = content == null ? new byte[0] : content;
        }
    }

    /** 上传内容超过上限。 */
    public static final class PayloadTooLargeException extends IOException {
        public PayloadTooLargeException(String message) {
            super(message);
        }
    }
}