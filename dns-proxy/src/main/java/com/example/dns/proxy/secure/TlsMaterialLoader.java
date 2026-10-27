package com.example.dns.proxy.secure;

import org.bouncycastle.openssl.PEMKeyPair;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

/**
 * PEM 证书/私钥加载器：证书链用 JDK CertificateFactory 解析（兼容含全链的 PEM），
 * 私钥用 BouncyCastle 解析（同时兼容 PKCS#8 "BEGIN PRIVATE KEY" 与
 * PKCS#1 "BEGIN RSA PRIVATE KEY" / SEC1 "BEGIN EC PRIVATE KEY"）。
 * 加载后通过随机挑战签名/验签比对证书公钥与私钥，确保二者确为一对。
 */
public final class TlsMaterialLoader {

    private static final int CHALLENGE_SIZE = 32;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();

    private TlsMaterialLoader() {
    }

    public static TlsMaterial load(String certFile, String keyFile) {
        return load(Path.of(certFile), Path.of(keyFile));
    }

    public static TlsMaterial load(Path certFile, Path keyFile) {
        checkReadableFile(certFile, "证书");
        checkReadableFile(keyFile, "私钥");
        List<X509Certificate> chain = loadCertificateChain(certFile);
        PrivateKey privateKey = loadPrivateKey(keyFile);
        verifyKeyPair(privateKey, chain.get(0), certFile, keyFile);
        return new TlsMaterial(privateKey, chain);
    }

    private static void checkReadableFile(Path file, String label) {
        if (file == null) {
            throw new TlsMaterialException(label + "文件路径不能为空");
        }
        if (!Files.exists(file)) {
            throw new TlsMaterialException(label + "文件不存在: " + file);
        }
        if (!Files.isRegularFile(file) || !Files.isReadable(file)) {
            throw new TlsMaterialException(label + "文件不可读: " + file);
        }
    }

    private static List<X509Certificate> loadCertificateChain(Path certFile) {
        try (InputStream in = Files.newInputStream(certFile)) {
            CertificateFactory certificateFactory = CertificateFactory.getInstance("X.509");
            Collection<? extends Certificate> certificates = certificateFactory.generateCertificates(in);
            List<X509Certificate> chain = new ArrayList<>();
            for (Certificate certificate : certificates) {
                if (certificate instanceof X509Certificate x509) {
                    chain.add(x509);
                }
            }
            if (chain.isEmpty()) {
                throw new TlsMaterialException("证书文件中未解析到 X.509 证书: " + certFile);
            }
            return List.copyOf(chain);
        } catch (IOException e) {
            throw new TlsMaterialException("读取证书文件失败: " + certFile + " - " + e.getMessage(), e);
        } catch (GeneralSecurityException e) {
            throw new TlsMaterialException("解析证书失败（请确认为 PEM 格式 X.509 证书）: "
                    + certFile + " - " + e.getMessage(), e);
        }
    }

    private static PrivateKey loadPrivateKey(Path keyFile) {
        try (PEMParser parser = new PEMParser(Files.newBufferedReader(keyFile))) {
            JcaPEMKeyConverter converter = new JcaPEMKeyConverter();
            Object entry;
            while ((entry = parser.readObject()) != null) {
                if (entry instanceof PEMKeyPair keyPair) {
                    // PKCS#1 "RSA PRIVATE KEY" / SEC1 "EC PRIVATE KEY"
                    return converter.getPrivateKey(keyPair.getPrivateKeyInfo());
                }
                if (entry instanceof org.bouncycastle.asn1.pkcs.PrivateKeyInfo privateKeyInfo) {
                    // PKCS#8 "PRIVATE KEY"（含 Ed25519/EC/RSA）
                    return converter.getPrivateKey(privateKeyInfo);
                }
                if (entry instanceof PKCS8EncryptedPrivateKeyInfo) {
                    throw new TlsMaterialException("不支持加密的私钥文件（请提供未加密的 PEM 私钥）: " + keyFile);
                }
                // "EC PARAMETERS" 等辅助条目：跳过继续
            }
            throw new TlsMaterialException("私钥文件中未找到支持的私钥格式"
                    + "（支持 PKCS#8 / PKCS#1 / SEC1）: " + keyFile);
        } catch (TlsMaterialException e) {
            throw e;
        } catch (IOException e) {
            throw new TlsMaterialException("读取私钥文件失败: " + keyFile + " - " + e.getMessage(), e);

        }
    }

    /**
     * 配对校验：用私钥对随机挑战数据签名，再用证书公钥验签。
     * 通过则为匹配的一对；算法不匹配或验签失败均拒绝，直接抛出启动级异常。
     */
    private static void verifyKeyPair(PrivateKey privateKey, X509Certificate leafCertificate,
                                      Path certFile, Path keyFile) {
        byte[] challenge = new byte[CHALLENGE_SIZE];
        SECURE_RANDOM.nextBytes(challenge);
        String signatureAlgorithm = resolveSignatureAlgorithm(
                privateKey.getAlgorithm(), leafCertificate.getPublicKey().getAlgorithm());
        try {
            Signature signer = Signature.getInstance(signatureAlgorithm);
            signer.initSign(privateKey);
            signer.update(challenge);
            byte[] signature = signer.sign();

            Signature verifier = Signature.getInstance(signatureAlgorithm);
            verifier.initVerify(leafCertificate.getPublicKey());
            verifier.update(challenge);
            if (!verifier.verify(signature)) {
                throw new TlsMaterialException("证书与私钥不匹配（配对验签失败）: "
                        + certFile + " / " + keyFile);
            }
        } catch (TlsMaterialException e) {
            throw e;
        } catch (GeneralSecurityException e) {
            throw new TlsMaterialException("证书与私钥配对校验失败: " + certFile + " / "
                    + keyFile + " - " + e.getMessage(), e);
        }
    }

    private static String resolveSignatureAlgorithm(String keyAlgorithm, String publicKeyAlgorithm) {
        String normalized = (publicKeyAlgorithm != null ? publicKeyAlgorithm : keyAlgorithm).toUpperCase();
        return switch (normalized) {
            case "RSA" -> "SHA256withRSA";
            case "EC", "ECDSA" -> "SHA256withECDSA";
            case "ED25519" -> "Ed25519";
            case "ED448" -> "Ed448";
            case "DSA" -> "SHA256withDSA";
            default -> throw new TlsMaterialException("不支持的密钥算法: " + normalized);
        };
    }
}