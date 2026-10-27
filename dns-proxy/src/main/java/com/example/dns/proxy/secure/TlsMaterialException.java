package com.example.dns.proxy.secure;

/**
 * TLS 材料加载失败：证书/私钥文件缺失、PEM 格式非法、证书链为空、
 * 或证书与私钥不匹配（配对验签失败）。启动期由调用方包装为启动失败异常。
 */
public class TlsMaterialException extends RuntimeException {

    public TlsMaterialException(String message) {
        super(message);
    }

    public TlsMaterialException(String message, Throwable cause) {
        super(message, cause);
    }
}