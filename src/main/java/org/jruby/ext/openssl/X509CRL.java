/***** BEGIN LICENSE BLOCK *****
 * Version: EPL 1.0/GPL 2.0/LGPL 2.1
 *
 * The contents of this file are subject to the Eclipse Public
 * License Version 1.0 (the "License"); you may not use this file
 * except in compliance with the License. You may obtain a copy of
 * the License at http://www.eclipse.org/legal/epl-v10.html
 *
 * Software distributed under the License is distributed on an "AS
 * IS" basis, WITHOUT WARRANTY OF ANY KIND, either express or
 * implied. See the License for the specific language governing
 * rights and limitations under the License.
 *
 * Copyright (C) 2006, 2007 Ola Bini <ola@ologix.com>
 *
 * Alternatively, the contents of this file may be used under the terms of
 * either of the GNU General Public License Version 2 or later (the "GPL"),
 * or the GNU Lesser General Public License Version 2.1 or later (the "LGPL"),
 * in which case the provisions of the GPL or the LGPL are applicable instead
 * of those above. If you wish to allow use of your version of this file only
 * under the terms of either the GPL or the LGPL, and not to allow others to
 * use your version of this file under the terms of the EPL, indicate your
 * decision by deleting the provisions above and replace them with the notice
 * and other provisions required by the GPL or the LGPL. If you do not delete
 * the provisions above, a recipient may use your version of this file under
 * the terms of any one of the EPL, the GPL or the LGPL.
 ***** END LICENSE BLOCK *****/
package org.jruby.ext.openssl;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.StringWriter;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.cert.CRLException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRLEntry;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1InputStream;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DLSequence;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.Time;
import org.bouncycastle.cert.X509CRLHolder;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.util.Strings;

import org.joda.time.DateTime;
import org.joda.time.DateTimeZone;
import org.jruby.Ruby;
import org.jruby.RubyArray;
import org.jruby.RubyClass;
import org.jruby.RubyFixnum;
import org.jruby.RubyModule;
import org.jruby.RubyNumeric;
import org.jruby.RubyObject;
import org.jruby.RubyString;
import org.jruby.RubyTime;
import org.jruby.anno.JRubyMethod;
import org.jruby.exceptions.RaiseException;
import org.jruby.ext.openssl.log.Logger;
import org.jruby.ext.openssl.shim.ASN1Shim;
import org.jruby.ext.openssl.x509store.PEMInputOutput;
import org.jruby.runtime.Arity;
import org.jruby.runtime.Block;
import org.jruby.runtime.ThreadContext;
import org.jruby.runtime.Visibility;
import org.jruby.runtime.builtin.IRubyObject;
import org.jruby.util.ByteList;

import static org.jruby.ext.openssl.OpenSSL.*;
import static org.jruby.ext.openssl.X509._X509;
import static org.jruby.ext.openssl.X509Extension.newExtension;
import static org.jruby.ext.openssl.StringHelper.appendGMTDateTime;
import static org.jruby.ext.openssl.StringHelper.appendLowerHexValue;
import static org.jruby.ext.openssl.util.RubySupport.newError;
import static org.jruby.ext.openssl.util.RubySupport.newString;

/**
 * @author <a href="mailto:ola.bini@ki.se">Ola Bini</a>
 */
public class X509CRL extends RubyObject {
    private static final long serialVersionUID = -2463300006179688577L;
    private static final Logger LOG = Logger.getLogger(X509CRL.class);

    static void createX509CRL(final Ruby runtime, final RubyModule X509, final RubyClass OpenSSLError) {
        RubyClass CRL = X509.defineClassUnder("CRL", runtime.getObject(), (r, klass) -> new X509CRL(r, klass));
        X509.defineClassUnder("CRLError", OpenSSLError, OpenSSLError.getAllocator());
        CRL.defineAnnotatedMethods(X509CRL.class);
    }

    private long version;
    private X509Name issuer;
    private RubyTime last_update;
    private RubyTime next_update;
    private RubyArray revoked;
    private RubyArray extensions;

    private IRubyObject signature_algorithm;

    private boolean changed = true;

    private java.security.cert.X509CRL crl = null;
    private transient X509CRLHolder crlHolder;
    private transient ASN1Primitive crlValue; // ASN1Sequence

    static RubyClass _CRL(final Ruby runtime) {
        return _X509(runtime).getClass("CRL");
    }

    public X509CRL(Ruby runtime, RubyClass type) {
        super(runtime, type);
    }

    java.security.cert.X509CRL originalCRL() {
        return originalCRL(false);
    }

    private java.security.cert.X509CRL originalCRL(boolean allowNull) {
        if (crl != null) return crl;
        if (crlHolder == null) {
            if (allowNull) return null;
            throw newCRLError(getRuntime(), "no CRL");
        }
        try {
            final byte[] encoded = crlHolder.getEncoded();
            return crl = generateCRL(encoded, 0, encoded.length);
        }
        catch (GeneralSecurityException|IOException ex) {
            throw newCRLError(getRuntime(), ex);
        }
    }

    private X509CRLHolder originalCRLHolder(boolean allowNull) throws IllegalStateException {
        if (crlHolder != null) return crlHolder;
        if (crl == null) {
            if (allowNull) return null;
            throw new IllegalStateException("no crl");
        }
        try {
            return crlHolder = new X509CRLHolder(crl.getEncoded());
        }
        catch (CRLException|IOException ex) {
            throw newCRLError(getRuntime(), ex);
        }
    }

    private byte[] getEncoded() throws IOException, CRLException {
        if (changed && (crlHolder != null || crl != null)) {
            return toASN1Sequence(getRuntime()).getEncoded(ASN1Encoding.DER);
        }
        return getEncodedOriginal();
    }

    private byte[] getEncodedOriginal() throws IOException, CRLException {
        if (crlHolder != null) return crlHolder.getEncoded();
        if (crl == null) throw newCRLError(getRuntime(), "no CRL");
        return crl.getEncoded();
    }

    java.security.cert.X509CRL getCRL() {
        return getCRL(false);
    }

    java.security.cert.X509CRL getCRL(boolean allowNull) {
        if (changed && (crlHolder != null || crl != null)) {
            try {
                final byte[] encoded = getEncoded();
                return generateCRL(encoded, 0, encoded.length);
            }
            catch (GeneralSecurityException|IOException ex) {
                throw newCRLError(getRuntime(), ex);
            }
        }
        return originalCRL(allowNull);
    }

    private static java.security.cert.X509CRL generateCRL(final byte[] bytes, final int offset, final int length)
        throws GeneralSecurityException {
        CertificateFactory factory = SecurityHelper.getCertificateFactory("X.509");
        return (java.security.cert.X509CRL) factory.generateCRL(new ByteArrayInputStream(bytes, offset, length));
    }

    // MRI: ossl_x509crl_initialize
    @JRubyMethod(name = "initialize", rest = true, visibility = Visibility.PRIVATE)
    public IRubyObject initialize(final ThreadContext context, final IRubyObject[] args, final Block block) {
        final Ruby runtime = context.runtime;
        checkFrozen();

        if ( Arity.checkArgumentCount(runtime, args, 0, 1) == 0 ) {
            if ( this.extensions == null ) this.extensions = runtime.newArray(8);
            return this;
        }

        final ByteList strList = StringHelper.readPossibleDERInput(context, args[0]).getByteList();
        final byte[] bytes = strList.unsafeBytes();
        final int offset = strList.getBegin(); final int length = strList.getRealSize();
        final java.security.cert.X509CRL parsed;
        try {
            parsed = generateCRL(bytes, offset, length);
        } catch (GeneralSecurityException e) {
            LOG.debugStack(runtime, null, e);
            throw newCRLError(runtime, e);
        }

        if ( parsed == null ) {
            throw newCRLError(runtime, ""); // MRI: "header too long" for OpenSSL::X509::CRL.new('')
        }

        this.crl = parsed;
        this.crlHolder = null;
        this.crlValue = null;
        this.signature_algorithm = null;

        final java.util.Date thisUpdate = parsed.getThisUpdate();
        this.last_update = thisUpdate != null ? X509Cert.newUtcTime(runtime, thisUpdate.getTime()) : null;
        final java.util.Date nextUpdate = parsed.getNextUpdate();
        this.next_update = nextUpdate != null ? X509Cert.newUtcTime(runtime, nextUpdate.getTime()) : null;
        this.issuer = X509Name.newName(runtime, parsed.getIssuerX500Principal());

        final int ver = parsed.getVersion();
        this.version = ver > 0 ? ver - 1 : 2;

        this.extensions = runtime.newArray(8);
        extractExtensions(context, parsed);

        this.revoked = null;
        Set<? extends X509CRLEntry> revokedCRLs = parsed.getRevokedCertificates();
        if ( revokedCRLs != null && ! revokedCRLs.isEmpty() ) {
            final X509CRLEntry[] revokedSorted = revokedCRLs.toArray(new X509CRLEntry[revokedCRLs.size()]);
            Arrays.sort(revokedSorted, 0, revokedSorted.length, Comparator.comparing(X509CRLEntry::getRevocationDate));
            for (X509CRLEntry entry : revokedSorted) {
                revokedInternal().append( X509Revoked.newInstance(context, entry) );
            }
        }

        this.changed = false;
        return this;
    }

    private void extractExtensions(final ThreadContext context, final java.security.cert.X509CRL crl) {
        try { // CertificateList contains TBSCertList with [0] EXPLICIT extensions last
            final ASN1Sequence certList = ASN1Sequence.getInstance(
                    new ASN1InputStream(crl.getEncoded()).readObject());
            final ASN1Sequence tbsCertList = ASN1Sequence.getInstance(certList.getObjectAt(0));
            final ASN1Encodable last = tbsCertList.getObjectAt(tbsCertList.size() - 1);
            if (last instanceof ASN1TaggedObject && ((ASN1TaggedObject) last).getTagNo() == 0) {
                final Extensions extensions = Extensions.getInstance(ASN1Shim.getTaggedObject((ASN1TaggedObject) last));
                for (ASN1ObjectIdentifier oid : extensions.getExtensionOIDs()) addExtension(context, oid, extensions);
                return;
            }
        } catch (IOException | CRLException | IllegalArgumentException e) {
            LOG.debugStack(context.runtime, "unable to process CRL extensions in order", e);
        }

        extractExtensionsCRL(context, crl); // fallback
    }

    private void addExtension(final ThreadContext context,
        final ASN1ObjectIdentifier extOID, final Extensions extensions) {
        final Extension ext = extensions.getExtension(extOID);
        final IRubyObject extension = newExtension(context.runtime, extOID, ext);
        this.extensions.append(extension);
    }

    private void extractExtensionsCRL(final ThreadContext context, final java.security.cert.X509Extension crl) {
        final Set<String> criticalExtOIDs = crl.getCriticalExtensionOIDs();
        if ( criticalExtOIDs != null ) {
            for ( final String extOID : criticalExtOIDs ) {
                addExtensionCRL(context, extOID, crl, true);
            }
        }

        final Set<String> nonCriticalExtOIDs = crl.getNonCriticalExtensionOIDs();
        if ( nonCriticalExtOIDs != null ) {
            for ( final String extOID : nonCriticalExtOIDs ) {
                addExtensionCRL(context, extOID, crl, false);
            }
        }
    }

    private void addExtensionCRL(final ThreadContext context,
        final String extOID, final java.security.cert.X509Extension crl,
        final boolean critical) {
        try {
            final IRubyObject extension = newExtension(context, extOID, crl, critical);
            if ( extension != null ) this.extensions.append(extension);
        }
        catch (IOException e) { throw newCRLError(context.runtime, e); }
    }

    // MRI: ossl_x509crl_copy
    @Override
    @JRubyMethod(visibility = Visibility.PRIVATE)
    public IRubyObject initialize_copy(final IRubyObject obj) {
        checkFrozen();
        if ( this == obj ) return this;
        final Ruby runtime = getRuntime();
        if ( !(obj instanceof X509CRL) ) {
            throw runtime.newTypeError(obj, _CRL(runtime));
        }
        super.initialize_copy(obj);

        final X509CRL other = (X509CRL) obj;
        this.version = other.version;
        this.issuer = X509Cert.copyName(runtime, other.issuer);
        this.last_update = X509Cert.copyTime(runtime, other.last_update);
        this.next_update = X509Cert.copyTime(runtime, other.next_update);
        this.revoked = other.revoked == null ? null : X509Revoked.copyRevoked(runtime, other.revoked);
        this.extensions = other.extensions == null ? null : X509Extension.copyExtensions(runtime, other.extensions, _CRLError(runtime));
        this.signature_algorithm = other.signature_algorithm == null ? null : other.signature_algorithm.dup();
        this.changed = other.changed;
        this.crl = other.crl;
        this.crlHolder = other.crlHolder;
        this.crlValue = other.crlValue;
        return this;
    }

    // MRI: ossl_x509crl_to_pem
    @JRubyMethod(name = {"to_pem", "to_s"})
    public IRubyObject to_pem(final ThreadContext context) {
        StringWriter writer = new StringWriter();
        try {
            PEMInputOutput.writeX509CRL(writer, getCRL());
            return RubyString.newString(context.runtime, writer.getBuffer());
        }
        catch (IOException e) {
            throw newCRLError(context.runtime, e);
        }
    }

    // MRI: ossl_x509crl_to_der
    @JRubyMethod
    public IRubyObject to_der(final ThreadContext context) {
        try {
            return newString(context.runtime, getEncoded());
        }
        catch (IOException|CRLException e) {
            throw newCRLError(context.runtime, e);
        }
    }

    // MRI: ossl_x509crl_to_text
    @JRubyMethod
    @SuppressWarnings("unchecked")
    public IRubyObject to_text(final ThreadContext context) {
        final Ruby runtime = context.runtime;
        final char[] S16 = StringHelper.S20;
        final StringBuilder text = new StringBuilder(160);

        text.append("Certificate Revocation List (CRL):\n");
        text.append(S16,0,8).append("Version ").append( this.version + 1 ).
             append(" (0x").append( Long.toHexString(this.version) ).append(")\n");
        text.append(S16,0,4).append("Signature Algorithm: ").append( signature_algorithm() ).append('\n');
        text.append(S16,0,8).append("Issuer: ").append( issuer() ).append('\n');
        text.append(S16,0,8).append("Last Update: ");
        appendGMTDateTime( text, getLastUpdate() ).append('\n');

        if ( ! next_update().isNil() ) {
            text.append(S16,0,8).append("Next Update: ");
            appendGMTDateTime( text, getNextUpdate() ).append('\n');
        } else {
            text.append(S16,0,8).append("Next Update: NONE\n");
        }

        if ( extensions != null && extensions.size() > 0 ) {
            text.append(S16,0,8).append("CRL extensions:\n");
            extensions_to_text(context, extensions, text, 12);
        }

        if ( revoked != null && revoked.size() > 0 ) {
            text.append("\nRevoked Certificates:\n");
            for ( int i = 0; i < revoked.size(); i++ ) {
                final X509Revoked rev = (X509Revoked) revoked.entry(i);
                final BigInteger serialInt = rev.getSerial();
                final String serial = serialInt.abs().toString(16).toUpperCase(Locale.ROOT);
                text.append(S16,0,4).append("Serial Number: ");
                if ( serialInt.signum() < 0 ) text.append('-');
                if ( serial.length() % 2 != 0 ) text.append('0');
                text.append(serial).append('\n');
                text.append(S16,0,8).append("Revocation Date: ");
                appendGMTDateTime( text, rev.getTime() ).append('\n');
                if ( rev.hasExtensions() ) {
                    text.append(S16,0,8).append("CRL entry extensions:\n");
                    extensions_to_text(context, (List) rev.getExtensions(), text, 12);
                }
            }
        }
        else {
            text.append("No Revoked Certificates.\n");
        }

        // TODO we shall parse / use crlValue when != null :
        text.append(S16,0,4).append("Signature Algorithm: ").append( signature_algorithm() ).append('\n');

        final byte[] signature = tryGetSignature();
        if ( signature != null ) {
            appendLowerHexValue(text, signature, 9, 54);
        }

        return RubyString.newString( runtime, text );
    }

    private byte[] tryGetSignature() {
        if (crl == null && crlHolder == null) return null;

        final java.security.cert.X509CRL crl = getCRL(true);
        return crl != null ? crl.getSignature() : null;
    }

    static void extensions_to_text(final ThreadContext context,
        final List<X509Extension> exts, final StringBuilder text, final int indent) {
        final char[] S20 = StringHelper.S20;
        for ( int i = 0; i < exts.size(); i++ ) {
            final X509Extension ext = exts.get(i);
            final ASN1ObjectIdentifier oid = ext.getRealObjectID();
            String no = oid == null ? "UNDEF" : ASN1.o2a(context.runtime, oid, true);
            if (no == null) { // MRI here just appends the OID string
                no = ASN1.oid2Sym(context.runtime, oid, true);
                if (no == null) no = oid.toString();
            }
            text.append(S20,0,indent).append( no ).append(": ");
            if ( ext.isRealCritical() ) text.append("critical");
            text.append('\n');
            final String value = ext.value(context).toString();
            for ( String val : value.split("\n") ) {
                text.append(S20,0,16).append( val ).append('\n');
            }
        }
    }

    @Override
    @JRubyMethod
    @SuppressWarnings("unchecked")
    public IRubyObject inspect() {
        return ObjectSupport.inspect(this, Collections.EMPTY_LIST);
    }

    // MRI: ossl_x509crl_get_version
    @JRubyMethod
    public IRubyObject version() {
        return RubyFixnum.newFixnum(getRuntime(), version);
    }

    // MRI: ossl_x509crl_set_version
    @JRubyMethod(name="version=")
    public IRubyObject set_version(final IRubyObject version) {
        final long ver = RubyNumeric.num2long(version);
        if ( ver < 0 ) throw newCRLError(getRuntime(), "version must be >= 0!");
        if ( ver != this.version ) this.changed = true;
        this.version = ver;
        return version;
    }

    // MRI: ossl_x509crl_get_signature_algorithm
    @JRubyMethod
    public IRubyObject signature_algorithm() {
        return signature_algorithm == null ?
            signature_algorithm = signature_algorithm(getRuntime()) :
                signature_algorithm;
    }

    private RubyString signature_algorithm(final Ruby runtime) {
        return RubyString.newString(runtime, getSignatureAlgorithm(runtime, "NULL"));
    }

    private String getSignatureAlgorithm(final Ruby runtime, final String def) {
        final X509CRLHolder crlHolder = originalCRLHolder(true);
        if ( crlHolder == null ) return def;

        ASN1ObjectIdentifier algId =
            crlHolder.toASN1Structure().getSignatureAlgorithm().getAlgorithm();
        final String algName = algId != null ? ASN1.o2a(runtime, algId, true) : null;
        return algName == null ? def : algName;
    }

    private X509Name getIssuer() {
        if ( this.issuer == null ) this.issuer = X509Name.newName(getRuntime());
        return this.issuer;
    }

    // MRI: ossl_x509crl_get_issuer
    @JRubyMethod
    public IRubyObject issuer() {
        return getIssuer();
    }

    // MRI: ossl_x509crl_set_issuer
    @JRubyMethod(name="issuer=")
    public IRubyObject set_issuer(final IRubyObject issuer) {
        final Ruby runtime = getRuntime();
        final X509Name name = X509Cert.checkName(runtime, issuer);
        if ( ! name.equals(this.issuer) ) this.changed = true;
        this.issuer = X509Cert.copyName(runtime, name);
        return issuer;
    }

    DateTime getLastUpdate() {
        if ( last_update == null ) return null;
        return last_update.getDateTime();
    }

    // MRI: ossl_x509crl_get_last_update
    @JRubyMethod
    public IRubyObject last_update() {
        return last_update == null ? getRuntime().getNil() : last_update;
    }

    // MRI: ossl_x509crl_set_last_update
    @JRubyMethod(name="last_update=")
    public IRubyObject set_last_update(final ThreadContext context, IRubyObject val) {
        this.last_update = X509Cert.toUtcTime(context, val);
        this.changed = true;
        return val;
    }

    DateTime getNextUpdate() {
        if ( next_update == null ) return null;
        return next_update.getDateTime();
    }

    // MRI: ossl_x509crl_get_next_update
    @JRubyMethod
    public IRubyObject next_update() {
        return next_update == null ? getRuntime().getNil() : next_update;
    }

    // MRI: ossl_x509crl_set_next_update
    @JRubyMethod(name="next_update=")
    public IRubyObject set_next_update(final ThreadContext context, IRubyObject val) {
        this.next_update = X509Cert.toUtcTime(context, val);
        this.changed = true;
        return val;
    }

    // MRI: ossl_x509crl_get_revoked
    @JRubyMethod
    public RubyArray revoked(ThreadContext context) {
        return revoked == null ? context.runtime.newEmptyArray() : X509Revoked.copyRevoked(context.runtime, revoked);
    }

    private RubyArray revokedInternal() {
        return revoked == null ? revoked = getRuntime().newArray(4) : revoked;
    }

    // MRI: ossl_x509crl_set_revoked
    @JRubyMethod(name="revoked=")
    public IRubyObject set_revoked(final IRubyObject revoked) {
        if (!(revoked instanceof RubyArray)) throw getRuntime().newTypeError(revoked, getRuntime().getArray());
        this.revoked = X509Revoked.copyRevoked(getRuntime(), (RubyArray) revoked);
        this.changed = true;
        return revoked;
    }

    // MRI: ossl_x509crl_add_revoked
    @JRubyMethod
    public IRubyObject add_revoked(final ThreadContext context, IRubyObject val) {
        final Ruby runtime = context.runtime;
        final X509Revoked revoked = X509Revoked.asRevoked(runtime, val);
        revokedInternal().append(X509Revoked.copy(runtime, revoked));
        this.changed = true;
        return val;
    }

    // MRI: ossl_x509crl_get_extensions
    @JRubyMethod
    public RubyArray extensions(ThreadContext context) {
        return extensions == null ? context.runtime.newEmptyArray() : X509Extension.copyExtensions(context.runtime, extensions);
    }

    private RubyArray extensionsInternal() {
        return extensions == null ? extensions = getRuntime().newArray(4) : extensions;
    }

    // MRI: ossl_x509crl_set_extensions
    @JRubyMethod(name="extensions=")
    public IRubyObject set_extensions(final IRubyObject extensions) {
        final Ruby runtime = getRuntime();
        if (!(extensions instanceof RubyArray)) throw runtime.newTypeError(extensions, runtime.getArray());
        this.extensions = X509Extension.copyExtensions(runtime, (RubyArray) extensions, _CRLError(runtime));
        this.changed = true;
        return extensions;
    }

    // MRI: ossl_x509crl_add_extension
    @JRubyMethod
    public IRubyObject add_extension(final IRubyObject extension) {
        final Ruby runtime = getRuntime();
        extensionsInternal().append(X509Extension.copyExtension(runtime, extension, _CRLError(runtime)));
        this.changed = true;
        return extension;
    }

    // MRI: ossl_x509crl_sign
    @JRubyMethod
    public IRubyObject sign(final ThreadContext context, final IRubyObject key, IRubyObject digest) {
        final Ruby runtime = context.runtime;
        final PKey pkey = X509Cert.checkPKey(runtime, key);
        final PrivateKey privateKey = X509Cert.checkPrivateKey(runtime, pkey);
        final String signatureAlgorithm = getSignatureAlgorithm(runtime, pkey, digest);

        final X500Name issuerName = getIssuer().getX500Name();
        final DateTime lastUpdate = getLastUpdate();
        if (lastUpdate == null) return this;
        final X509v2CRLBuilder generator = new X509v2CRLBuilder(issuerName, lastUpdate.toDate());
        final DateTime nextUpdate = getNextUpdate();
        if ( nextUpdate != null ) generator.setNextUpdate(nextUpdate.toDate());

        if ( revoked != null ) {
            for ( int i = 0; i < revoked.size(); i++ ) {
                final X509Revoked rev = X509Revoked.asRevoked(runtime, revoked.eltInternal(i));
                final DateTime revTime = rev.getTime();
                if (revTime == null) throw X509Revoked.newRevokedError(runtime, "revocation time not set");

                final Extensions revExts;
                if ( rev.hasExtensions() ) {
                    final RubyArray exts = rev.getExtensions();
                    final ASN1Encodable[] array = new ASN1Encodable[ exts.size() ];
                    try {
                        for ( int j = 0; j < exts.size(); j++ ) {
                            final X509Extension ext = (X509Extension) exts.entry(j);
                            array[j] = ext.toASN1Sequence();
                        }
                        revExts = Extensions.getInstance( new DERSequence(array) );
                    }
                    catch (IOException | IllegalArgumentException e) { throw newCRLError(runtime, e); }
                }
                else {
                    revExts = null;
                }

                generator.addCRLEntry(rev.getSerial(), revTime.withZone(DateTimeZone.UTC).toDate(), revExts);
            }
        }

        if ( extensions != null ) {
            try {
                for ( int i = 0; i < extensions.size(); i++ ) {
                    final X509Extension ext = (X509Extension) extensions.entry(i);
                    final ASN1ObjectIdentifier oid = ext.getRealObjectID();
                    if ( oid == null ) throw newCRLError(runtime, "invalid extension: missing OID");
                    generator.addExtension(oid, ext.isRealCritical(), ext.getRealValueEncoded());
                }
            }
            catch (IOException | IllegalArgumentException e) { throw newCRLError(runtime, e); }
        }

        try {
            final JcaContentSignerBuilder signerBuilder = new JcaContentSignerBuilder(signatureAlgorithm);
            // pin the provider - the default helper signs on any registered provider
            final Provider provider = SecurityHelper.getSecurityProvider();
            if (provider != null) signerBuilder.setProvider(provider);
            ContentSigner signer = signerBuilder.build(privateKey);
            this.crlHolder = generator.build( signer );
            this.crl = null;
            this.crlValue = null;
            this.signature_algorithm = null;
        }
        catch (OperatorCreationException e) {
            LOG.debugStack(runtime, null, e);
            final Exception cause = (e.getCause() instanceof Exception) ? (Exception) e.getCause() : e;
            throw newCRLError(runtime, cause);
        }
        catch (IllegalStateException e) {
            LOG.debugStack(runtime, null, e); throw newCRLError(runtime, e);
        }
        catch (Exception e) {
            LOG.debugStack(runtime, null, e); throw newCRLError(runtime, e);
        }
        catch (Throwable ex) {
            return throwOperationErrorOrOriginal(runtime, ex);
        }

        final ASN1Primitive crlVal = getCRLValue(runtime);

        ASN1Sequence v1 = (ASN1Sequence) ( ((ASN1Sequence) crlVal).getObjectAt(0) );
        final ASN1EncodableVector build1 = new ASN1EncodableVector();
        int copyIndex = 0;
        if ( v1.getObjectAt(0) instanceof ASN1Integer ) copyIndex++;
        build1.add( new ASN1Integer(this.version) );
        while ( copyIndex < v1.size() ) {
            build1.add( v1.getObjectAt(copyIndex++) );
        }
        final ASN1EncodableVector build2 = new ASN1EncodableVector();
        build2.add( new DLSequence(build1) );
        build2.add( ((ASN1Sequence) crlVal).getObjectAt(1) );
        build2.add( ((ASN1Sequence) crlVal).getObjectAt(2) );

        this.crlValue = new DLSequence(build2);
        changed = false;
        return this;
    }

    private static String getSignatureAlgorithm(final Ruby runtime, final PKey key, final IRubyObject digest) {
        // Have to obey some artificial constraints of the OpenSSL implementation. Stupid.
        final String keyAlg = key.getAlgorithm();

        // PureEdDSA (Ed25519/Ed448) — no digest needed
        if (digest.isNil() && PKeyEdDSA.isEdDSAAlgorithm(keyAlg)) {
            return keyAlg;
        }

        final String digAlg;
        final String digName;
        if (digest instanceof Digest) {
            digAlg = ((Digest) digest).getShortAlgorithm();
            digName = ((Digest) digest).getName();
        } else if (digest instanceof RubyString) {
            digAlg = Strings.toUpperCase(digest.asJavaString());
            digName = null;
        } else {
            throw runtime.newTypeError(digest, Digest._Digest(runtime));
        }

        if ( "DSA".equalsIgnoreCase(keyAlg) ) {
            if ( "MD5".equalsIgnoreCase( digAlg ) ) {
                throw newCRLError(runtime, "unsupported key / digest algorithm ("+ key +" / "+ digAlg +")");
            }
        }
        else if ( "RSA".equalsIgnoreCase(keyAlg) ) {
            if ( "DSS1".equals(digAlg) || "DSS1".equals(digName) ) {
                throw newCRLError(runtime, "unsupported key / digest algorithm ("+ key +" / "+ digAlg +")");
            }
        }

        return digAlg + "WITH" + keyAlg;
    }

    private ASN1Primitive getCRLValue(final Ruby runtime) {
        if (this.crlValue != null) return this.crlValue;
        return this.crlValue = readCRL(runtime);
    }

    private ASN1Sequence toASN1Sequence(final Ruby runtime) {
        final ASN1Sequence certificateList = (ASN1Sequence) getCRLValue(runtime);
        final ASN1Sequence originalTbsCertList = (ASN1Sequence) certificateList.getObjectAt(0);

        final ASN1EncodableVector tbsCertList = new ASN1EncodableVector();

        final int index = originalTbsCertList.getObjectAt(0) instanceof ASN1Integer ? 1 : 0;
        if (index == 1) {
            tbsCertList.add(new ASN1Integer(this.version));
        }
        tbsCertList.add(originalTbsCertList.getObjectAt(index));
        tbsCertList.add(getIssuer().getX500Name());
        final DateTime lastUpdate = getLastUpdate();
        if (lastUpdate == null) throw newCRLError(runtime, "last update not set");
        tbsCertList.add(new Time(lastUpdate.toDate()));
        final DateTime nextUpdate = getNextUpdate();
        if (nextUpdate != null) tbsCertList.add(new Time(nextUpdate.toDate()));

        if (revoked != null && revoked.size() > 0) {
            final ASN1EncodableVector revokedEntries = new ASN1EncodableVector(revoked.size());
            try {
                for (int i = 0; i < revoked.size(); i++) {
                    revokedEntries.add(X509Revoked.asRevoked(runtime, revoked.eltInternal(i)).toASN1Sequence());
                }
            } catch (IOException e) {
                throw newCRLError(runtime, e);
            }
            tbsCertList.add(new DLSequence(revokedEntries));
        }

        if (extensions != null && extensions.size() > 0) {
            final ASN1Encodable[] extensionEntries = new ASN1Encodable[extensions.size()];
            try {
                for (int i = 0; i < extensions.size(); i++) {
                    extensionEntries[i] = ((X509Extension) extensions.eltInternal(i)).toASN1Sequence();
                }
            }
            catch (IOException e) {
                throw newCRLError(runtime, e);
            }
            tbsCertList.add(new DERTaggedObject(true, 0, new DERSequence(extensionEntries)));
        }

        return new DLSequence(new ASN1Encodable[] {
                new DLSequence(tbsCertList),
                certificateList.getObjectAt(1),
                certificateList.getObjectAt(2)
        });
    }

    private ASN1Primitive readCRL(final Ruby runtime) {
        try {
            return ASN1.readObject(getEncodedOriginal());
        }
        catch (CRLException|IOException e) {
            throw newCRLError(runtime, e);
        }
    }

    // MRI: ossl_x509crl_verify
    @JRubyMethod
    public IRubyObject verify(final ThreadContext context, final IRubyObject key) {
        final Ruby runtime = context.runtime;
        final PKey pkey = X509Cert.checkPKey(runtime, key);

        if ( crl == null && crlHolder == null ) {
            throw newCRLError(runtime, "unknown signature algorithm");
        }
        if ( changed ) return runtime.getFalse();

        final PublicKey publicKey = pkey.getPublicKey();
        if ( publicKey == null ) return runtime.getFalse();

        try {
            boolean valid = SecurityHelper.verify(originalCRL(), publicKey, true);
            return runtime.newBoolean(valid);
        }
        catch (GeneralSecurityException e) {
            LOG.debug(runtime, "verify failed", e);
            return runtime.getFalse();
        }
        catch (Throwable ex) {
            return throwOperationErrorOrOriginal(runtime, ex);
        }
    }

    // overridden in lib/openssl/x509.rb
    @Override
    @JRubyMethod(name = "==")
    public IRubyObject op_equal(ThreadContext context, IRubyObject obj) {
        if (this == obj) return context.runtime.getTrue();
        if (obj instanceof X509CRL) {
            boolean equal;
            try {
                equal = Arrays.equals(getEncoded(), ((X509CRL) obj).getEncoded());
            }
            catch (IOException|CRLException e) {
                throw newCRLError(context.runtime, e);
            }
            return context.runtime.newBoolean(equal);
        }
        return context.runtime.getFalse();
    }

    @Override
    public Object toJava(Class target) {
        if (target.isAssignableFrom(java.security.cert.X509CRL.class)) {
            return getCRL();
        }
        return super.toJava(target);
    }

    private static RubyClass _CRLError(final Ruby runtime) {
        return _X509(runtime).getClass("CRLError");
    }

    static RaiseException newCRLError(Ruby runtime, Exception e) {
        return newError(runtime, _CRLError(runtime), e);
    }

    private static RaiseException newCRLError(Ruby runtime, String message) {
        return newError(runtime, _CRLError(runtime), message);
    }

}// X509CRL
