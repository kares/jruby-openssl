/*
 * The MIT License
 *
 * Copyright 2014 Karol Bucek.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */
package org.jruby.ext.openssl;

import java.security.AlgorithmParameters;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Security;
import java.security.Signature;
import java.security.SignatureException;
import java.security.cert.CRLException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.util.concurrent.atomic.AtomicInteger;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKeyFactory;
import javax.net.ssl.SSLContext;

import org.jruby.ext.openssl.log.Logger;
import org.jruby.ext.openssl.shim.ProviderShim;
import org.jruby.util.SafePropertyAccessor;

/**
 * Java Security (and JCE) helpers.
 *
 * @author kares
 */
public abstract class SecurityHelper {

    private static final Logger LOG = Logger.getLogger(SecurityHelper.class);

    static final String BC_PROVIDER_CLASS = "org.bouncycastle.jce.provider.BouncyCastleProvider";
    public static final String BC_PROVIDER_NAME = "BC";
    static final String BC_FIPS_PROVIDER_CLASS = "org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider";
    public static final String BC_FIPS_PROVIDER_NAME = "BCFIPS";

    static volatile boolean initSecurityProvider = true;
    static volatile Provider securityProvider; // 'BC' (or 'BCFIPS') provider
    static volatile Boolean registerProvider;

    static final String BC_JSSE_PROVIDER_CLASS = "org.bouncycastle.jsse.provider.BouncyCastleJsseProvider";
    private static final String BC_JSSE_PROVIDER_NAME = "BCJSSE";
    static volatile boolean initJsseProvider = true;
    static volatile Provider jsseProvider;

    /**
     * @implNote needs to be lazy; happen after {@link #setFipsVariant(boolean)}
     * @return main (BC) security provider
     */
    public static Provider getSecurityProvider() {
        Provider provider = securityProvider;
        if (provider == null) {
            provider = initSecurityProvider();
            if (provider != null) doRegisterProvider(provider);
        }
        return provider;
    }

    private static synchronized Provider initSecurityProvider() {
        Provider provider = securityProvider;
        if (provider == null && initSecurityProvider) {
            final boolean fips = isFipsVariant();
            final String providerName = fips ? BC_FIPS_PROVIDER_NAME : BC_PROVIDER_NAME;
            final String providerClass = fips ? BC_FIPS_PROVIDER_CLASS : BC_PROVIDER_CLASS;
            // reuse when provider already registered (e.g. via java.security configuration)
            provider = Security.getProvider(providerName);
            if (provider != null && !providerClass.equals(provider.getClass().getName())) {
                // a provider registered under the BC name but of a different class
                final String msg = "registered security provider '" + providerName + "' is not " +
                        providerClass + " (got " + provider.getClass().getName() + ')';
                if (fips) throw new SecurityException(msg);
                LOG.info(msg);
            }
            if (provider != null) {
                LOG.info("reusing registered security provider: " + providerName);
                setSecurityProvider(provider, false);
            } else {
                provider = setBouncyCastleProvider(providerClass);
            }
            initSecurityProvider = false;
        }
        return provider;
    }

    public static synchronized void setSecurityProvider(final Provider provider) {
        // once resolved in FIPS mode the (validated) provider must not be swapped out
        if (isFipsVariant() && securityProvider != null) {
            throw new SecurityException("can not replace security provider");
        }
        setSecurityProvider(provider, true);
    }

    static synchronized void setSecurityProvider(final Provider provider, final boolean log) {
        if (provider != null && log) LOG.info("using security provider: " + provider);
        securityProvider = provider;
    }

    static Provider setBouncyCastleProvider(final String className) {
        Provider provider = newBouncyCastleProvider(className);
        setSecurityProvider(provider);
        return provider;
    }

    /**
     * @implNote needs to be lazy; happen after {@link #setFipsVariant(boolean)}
     * @return (BC-JSSE) SSL SPI provider
     */
    public static Provider getJsseProvider() {
        Provider provider = jsseProvider;
        if (provider == null && initJsseProvider) provider = initJsseProvider(sslProviderName);
        return provider;
    }

    private static void setJsseProvider(final Provider provider, final boolean log) {
        if (provider != null && log) LOG.info("using ssl provider: " + provider);
        jsseProvider = provider; // even if null - we can operate without jsse provider
        initJsseProvider = false;
    }

    private static synchronized Provider initJsseProvider(final String name) {
        Provider provider = jsseProvider;
        if (provider == null && initJsseProvider) {
            if (name != null) {
                provider = Security.getProvider(name);
                if (provider != null) {
                    LOG.info("reusing registered ssl provider: " + name);
                }
            }
            if (provider == null && BC_JSSE_PROVIDER_NAME.equals(name)) {
                provider = newBouncyCastleJsseProvider();
            } else if (provider == null && name != null) {
                LOG.debug("unknown ssl provider name: " + name);
            }
            setJsseProvider(provider, false);
        }
        return provider;
    }

    @SuppressWarnings("ClassNewInstance") // let constructor errors propagate past ReflectiveOperationException
    private static Provider newBouncyCastleJsseProvider() {
        try {
            final Class<? extends Provider> providerClass =
                    (Class<? extends Provider>) Class.forName(BC_JSSE_PROVIDER_CLASS);
            final Provider cryptoProvider = getSecurityProvider();
            // default JDK providers lack algorithms BCJSSE's TLS 1.3 needs (e.g. X25519)
            if (cryptoProvider != null) {
                if (isFipsVariant()) { // fipsMode: true so BCJSSE operates with FIPS constraints
                    return providerClass.getConstructor(boolean.class, Provider.class)
                            .newInstance(true, cryptoProvider);
                }
                return providerClass.getConstructor(Provider.class).newInstance(cryptoProvider);
            } else {
                LOG.info("instantiating ssl provider without BC crypto provider " +
                        "(features such as TLS key_share extension will be limited)");
                return providerClass.newInstance();
            }
        } catch (ReflectiveOperationException ex) {
            LOG.debug("can not instantiate JSSE provider (" + BC_JSSE_PROVIDER_CLASS + ")", ex);
        }
        return null;
    }

    @SuppressWarnings("ClassNewInstance") // let constructor errors propagate past ReflectiveOperationException
    private static Provider newBouncyCastleProvider(final String klass) {
        try {
            return (Provider) Class.forName(klass).newInstance();
        } catch (ReflectiveOperationException ex) {
            LOG.debug("can not instantiate provider (" + klass  + ")", ex);
        }
        return null;
    }

    static final AtomicInteger FIPS_VARIANT = new AtomicInteger();
    private static final int FIPS_VARIANT_TRUE = 1;
    private static final int FIPS_VARIANT_FALSE = -1;

    /**
     * Which (gem) variant is loaded, decides where cryptographic operations are routed.
     */
    public static boolean isFipsVariant() {
        assert FIPS_VARIANT.get() != 0;
        return FIPS_VARIANT.get() == FIPS_VARIANT_TRUE;
    }

    @Deprecated
    @SuppressWarnings("InlineMeSuggester")
    public static boolean isFipsMode() {
        return isFipsVariant();
    }

    static void setFipsVariant(final boolean fipsVariant) {
        final int fipsVariantValue = fipsVariant ? FIPS_VARIANT_TRUE : FIPS_VARIANT_FALSE;
        final boolean latched = FIPS_VARIANT.compareAndSet(0, fipsVariantValue);
        if (!latched && FIPS_VARIANT.get() != fipsVariantValue) {
            throw new SecurityException("unexpected FIPS mode adjustment (" + fipsVariant + ")");
        }
        // provider is resolved lazily, if already resolved (e.g. an early getSecurityProvider)
        // setting FIPS would keep a non-FIPS provider
        if (latched && fipsVariant && !initSecurityProvider) {
            throw new SecurityException("FIPS mode requested after the security provider was initialized");
        }
    }

    /**
     * Whether FIPS is not merely available but <em>enforced</em>.
     *
     * @implNote asked crypto module on every call: approved-only has a per-thread component whenever its
     * not switched on globally, so a captured answer belongs to whichever thread happened to load OpenSSL
     */
    static boolean isApprovedOnlyMode() {
        // avoid isFipsVariant() - asking before variant latched has a defined answer (false)
        return FIPS_VARIANT.get() == FIPS_VARIANT_TRUE && ProviderShim.isInApprovedOnlyMode();
    }

    static void checkAndRegisterProviderOnce() {
        final String register = SafePropertyAccessor.getProperty("jruby.openssl.provider.register");
        setRegisterProvider(Boolean.parseBoolean(register));
    }

    static synchronized void setRegisterProvider(final boolean register) {
        registerProvider = Boolean.valueOf(register);
        Provider provider = securityProvider;
        if (provider != null) doRegisterProvider(provider);
    }

    private static void doRegisterProvider(final Provider securityProvider) {
        if (registerProvider != null) {
            synchronized(SecurityHelper.class) {
                final Boolean register = registerProvider;
                if (register != null && register.booleanValue()) {
                    if (securityProvider != null) {
                        Security.addProvider(securityProvider);
                        registerProvider = null;
                    }
                }
            }
        }
    }

    public static CertificateFactory getCertificateFactory(final String type)
        throws CertificateException {
        try {
            final Provider provider = getSecurityProvider();
            if ( provider != null ) return getCertificateFactory(type, provider);
        }
        catch (CertificateException e) {
            if (isFipsVariant()) throw e;
            LOG.debugStack("getCertificateFactory", e);
        }
        return CertificateFactory.getInstance(type);
    }

    static CertificateFactory getCertificateFactory(final String type, final Provider provider)
        throws CertificateException {
        return CertificateFactory.getInstance(type, provider);
    }

    public static KeyFactory getKeyFactory(final String algorithm) throws NoSuchAlgorithmException {
        try {
            final Provider provider = getSecurityProvider();
            if (provider != null) return getKeyFactory(algorithm, provider);
        }
        catch (NoSuchAlgorithmException e) {
            if (isFipsVariant()) throw e;
            LOG.debug("getKeyFactory", e);
        }
        return KeyFactory.getInstance(algorithm);
    }

    static KeyFactory getKeyFactory(final String algorithm, final Provider provider)
        throws NoSuchAlgorithmException {
        return KeyFactory.getInstance(algorithm, provider);
    }

    public static AlgorithmParameters getAlgorithmParameters(final String algorithm) throws NoSuchAlgorithmException {
        try {
            final Provider provider = getSecurityProvider();
            if (provider != null) return AlgorithmParameters.getInstance(algorithm, provider);
        }
        catch (NoSuchAlgorithmException e) {
            if (isFipsVariant()) throw e;
            LOG.debug("getAlgorithmParameters", e);
        }
        return AlgorithmParameters.getInstance(algorithm);
    }

    public static KeyPairGenerator getKeyPairGenerator(final String algorithm)
        throws NoSuchAlgorithmException {
        try {
            final Provider provider = getSecurityProvider();
            if (provider != null) return getKeyPairGenerator(algorithm, provider);
        }
        catch (NoSuchAlgorithmException e) {
            if (isFipsVariant()) throw e;
            LOG.debug("getKeyPairGenerator", e);
        }
        return KeyPairGenerator.getInstance(algorithm);
    }

    static KeyPairGenerator getKeyPairGenerator(final String algorithm, final Provider provider)
        throws NoSuchAlgorithmException {
        return KeyPairGenerator.getInstance(algorithm, provider);
    }

    public static KeyStore getKeyStore(final String type) throws KeyStoreException {
        if ("JKS".equals(type)) return KeyStore.getInstance(type); // JDK built-in (only) format

        try {
            final Provider provider = getSecurityProvider();
            if (provider != null) return getKeyStore(type, provider);
        }
        // keystore type is a container format, not an approved algorithm - fall back under FIPS
        catch (KeyStoreException e) {
            LOG.debug("getKeyStore", e);
        }
        return KeyStore.getInstance(type);
    }

    public static KeyStore getKeyStore(final String type, final String providerName)
        throws KeyStoreException, NoSuchProviderException {
        try {
            final Provider provider = getSecurityProvider();
            if (provider != null && providerName.equals(provider.getName())) {
                return getKeyStore(type, provider);
            }
        }
        catch (KeyStoreException e) {
            LOG.debug("getKeyStore", e);
        }
        return KeyStore.getInstance(type, providerName);
    }

    static KeyStore getKeyStore(final String type, final Provider provider) throws KeyStoreException {
        return KeyStore.getInstance(type, provider);
    }

    public static MessageDigest getMessageDigest(final String algorithm) throws NoSuchAlgorithmException {
        try {
            final Provider provider = getSecurityProvider();
            if (provider != null) return getMessageDigest(algorithm, provider);
        }
        catch (NoSuchAlgorithmException e) {
            if (isFipsVariant()) throw e;
            LOG.debug("getMessageDigest", e);
        }
        return MessageDigest.getInstance(algorithm);
    }

    static MessageDigest getMessageDigest(final String algorithm, final Provider provider)
        throws NoSuchAlgorithmException {
        return MessageDigest.getInstance(algorithm, provider);
    }

    public static SecureRandom getSecureRandom() throws NoSuchAlgorithmException {
        try {
            final SecureRandom secureRandom = getSecureRandomInstance();
            if (secureRandom != null) return secureRandom;
        }
        catch (NoSuchAlgorithmException e) {
            if (isFipsVariant()) throw e;
            LOG.debug("getSecureRandom", e);
        }
        return new SecureRandom();
    }

    static SecureRandom getSecureRandomStrong() throws NoSuchAlgorithmException {
        try {
            final SecureRandom secureRandom = getSecureRandomInstance();
            if (secureRandom != null) return secureRandom;
        }
        catch (NoSuchAlgorithmException e) {
            if (isFipsVariant()) throw e;
            LOG.debug("getSecureRandomStrong", e);
        }
        return SecureRandom.getInstanceStrong();
    }

    private static SecureRandom getSecureRandomInstance() throws NoSuchAlgorithmException {
        final Provider provider = getSecurityProvider();
        if (provider != null) { // "DEFAULT" supported by BC providers
            return SecureRandom.getInstance("DEFAULT", provider);
        }
        return null;
    }

    public static Cipher getCipher(final String transformation)
        throws NoSuchAlgorithmException, NoSuchPaddingException {
        try {
            final Provider provider = getSecurityProvider();
            if (provider != null) return getCipher(transformation, provider);
        }
        catch (NoSuchAlgorithmException | NoSuchPaddingException e) {
            LOG.debug("getCipher", e);
            if (isFipsVariant()) throw e;
        }
        return Cipher.getInstance(transformation);
    }

    static Cipher getCipher(final String transformation, final Provider provider)
        throws NoSuchAlgorithmException, NoSuchPaddingException {
        return Cipher.getInstance(transformation, provider);
    }

    public static Signature getSignature(final String algorithm) throws NoSuchAlgorithmException {
        try {
            final Provider provider = getSecurityProvider();
            if (provider != null) return getSignature(algorithm, provider);
        }
        catch (NoSuchAlgorithmException e) {
            LOG.debug("getSignature", e);
            if (isFipsVariant()) throw e;
        }
        return Signature.getInstance(algorithm);
    }

    static Signature getSignature(final String algorithm, final Provider provider)
        throws NoSuchAlgorithmException {
        return Signature.getInstance(algorithm, provider);
    }

    public static Mac getMac(final String algorithm) throws NoSuchAlgorithmException {
        final Provider provider = getSecurityProvider();
        if (provider != null) {
            final Mac mac = getMac(algorithm, provider, !isFipsVariant()); // FIPS: non-silent -> fail closed
            if (mac != null) return mac;
        }
        return Mac.getInstance(algorithm);
    }

    static Mac getMac(final String algorithm, final Provider provider)
        throws NoSuchAlgorithmException {
        return getMac(algorithm, provider, false);
    }

    private static Mac getMac(final String algorithm, final Provider provider, boolean silent)
        throws NoSuchAlgorithmException {
        try {
            return Mac.getInstance(algorithm, provider);
        }
        catch (NoSuchAlgorithmException e) {
            if ( silent ) return null;
            throw e;
        }
    }

    public static KeyGenerator getKeyGenerator(final String algorithm) throws NoSuchAlgorithmException {
        try {
            final Provider provider = getSecurityProvider();
            if (provider != null) return getKeyGenerator(algorithm, provider);
        }
        catch (NoSuchAlgorithmException e) {
            LOG.debug("getKeyGenerator", e);
            if (isFipsVariant()) throw e;
        }
        catch (SecurityException e) {
            LOG.debugStack(e);
            if (isFipsVariant()) throw e;
        }
        return KeyGenerator.getInstance(algorithm);
    }

    static KeyGenerator getKeyGenerator(final String algorithm, final Provider provider)
        throws NoSuchAlgorithmException {
        return KeyGenerator.getInstance(algorithm, provider);
    }

    public static KeyAgreement getKeyAgreement(final String algorithm) throws NoSuchAlgorithmException {
        try {
            final Provider provider = getSecurityProvider();
            if (provider != null) return getKeyAgreement(algorithm, provider);
        }
        catch (NoSuchAlgorithmException e) {
            LOG.debug("getKeyAgreement", e);
            if (isFipsVariant()) throw e;
        }
        catch (SecurityException e) {
            LOG.debugStack(e);
            if (isFipsVariant()) throw e;
        }
        return KeyAgreement.getInstance(algorithm);
    }

    static KeyAgreement getKeyAgreement(final String algorithm, final Provider provider)
        throws NoSuchAlgorithmException {
        return KeyAgreement.getInstance(algorithm, provider);
    }

    public static SecretKeyFactory getSecretKeyFactory(final String algorithm) throws NoSuchAlgorithmException {
        try {
            final Provider provider = getSecurityProvider();
            if (provider != null) return getSecretKeyFactory(algorithm, provider);
        }
        catch (NoSuchAlgorithmException e) {
            LOG.debug("getSecretKeyFactory", e);
            if (isFipsVariant()) throw e;
        }
        catch (SecurityException e) {
            LOG.debugStack(e);
            if (isFipsVariant()) throw e;
        }
        return SecretKeyFactory.getInstance(algorithm);
    }

    static SecretKeyFactory getSecretKeyFactory(final String algorithm, final Provider provider)
        throws NoSuchAlgorithmException {
        return SecretKeyFactory.getInstance(algorithm, provider);
    }

    private static final String sslProviderName;
    static {
        String sslProvider = SafePropertyAccessor.getProperty("jruby.openssl.provider.ssl", BC_JSSE_PROVIDER_NAME);
        switch (sslProvider.trim()) {
            case "BC": case "bc": case "bcjsse": case "BCJSSE": case "true":
                sslProvider = BC_JSSE_PROVIDER_NAME;
                break;
            case "": case "false":
                sslProvider = null; // usually SunJSSE (default) on OpenJDK
                break;
        }
        sslProviderName = sslProvider;
    }

    public static SSLContext getSSLContext(final String protocol) throws NoSuchAlgorithmException {
        // prefer BC-JSSE for real TLS but fall back to JDK (SunJSSE) for "SSL" (SSLv23)
        if (sslProviderName == BC_JSSE_PROVIDER_NAME && !"SSL".equals(protocol)) {
            try {
                final Provider provider = getJsseProvider();
                if (provider != null) return getSSLContext(protocol, provider);
            }
            catch (NoSuchAlgorithmException e) {
                LOG.debug("getSSLContext", e);
                if (isFipsVariant()) throw e;
            }
        }
        if (isFipsVariant()) return getProviderSSLContext("SSL".equals(protocol) ? "TLS" : protocol);
        return SSLContext.getInstance(protocol); // built-in (SunJSSE) provider
    }

    // BC has no "SSL" context, default maps to "TLS" (min-version + approved-only keep negotiation at TLS 1.2+)
    private static SSLContext getProviderSSLContext(final String protocol) throws NoSuchAlgorithmException {
        assert !"SSL".equals(protocol);

        final Provider provider = getJsseProvider();
        if (provider == null) {
            // FIPS: TLS must run on the validated BC-JSSE provider - never fall back to a non-approved stack
            throw new NoSuchAlgorithmException("No JSSE provider to resolve SSL protocol '" + protocol + "'");
        }
        return getSSLContext(protocol, provider);
    }

    private static SSLContext getSSLContext(final String protocol, final Provider provider)
        throws NoSuchAlgorithmException {
        return SSLContext.getInstance(protocol, provider);
    }

    /**
     * @implNote {@link X509Certificate#verify(PublicKey)} resolves the signature
     * through JDK's default provider - certificates read from a JKS keystore stay
     * {@code sun.security.x509.X509CertImpl} and would verify off-provider
     */
    public static void verify(final X509Certificate cert, final PublicKey publicKey)
        throws CertificateException, NoSuchAlgorithmException, InvalidKeyException, SignatureException {
        final Provider provider = getSecurityProvider();
        if (provider == null) {
            try {
                cert.verify(publicKey);
            }
            catch (NoSuchProviderException e) {
                throw new SignatureException(e);
            }
            return;
        }
        cert.verify(publicKey, provider);
    }

    public static boolean verify(final X509CRL crl, final PublicKey publicKey)
        throws NoSuchAlgorithmException, CRLException, InvalidKeyException, SignatureException {
        return verify(crl, publicKey, false);
    }

    static boolean verify(final X509CRL crl, final PublicKey publicKey, final boolean silent)
        throws NoSuchAlgorithmException, CRLException, InvalidKeyException, SignatureException {
        try {
            final Provider provider = getSecurityProvider();
            if (provider != null) {
                crl.verify(publicKey, provider);
            }
            else {
                crl.verify(publicKey);
            }
            return true;
        }
        catch (SignatureException e) {
            if (silent) return false;
            throw e;
        }
        catch (NoSuchProviderException e) {
            if (silent) return false;
            throw new SignatureException(e);
        }
    }
}
