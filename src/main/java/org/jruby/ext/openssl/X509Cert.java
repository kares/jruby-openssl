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

import java.security.InvalidKeyException;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SignatureException;
import java.security.cert.Certificate;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;

import java.security.interfaces.DSAPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Date;
import java.util.Enumeration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.DLSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;

import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.asn1.x509.TBSCertificate;
import org.bouncycastle.asn1.x509.Time;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.joda.time.DateTime;
import org.jruby.Ruby;
import org.jruby.RubyArray;
import org.jruby.RubyBoolean;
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
import org.jruby.ext.openssl.impl.ASN1Registry;
import org.jruby.ext.openssl.shim.ASN1Shim;
import org.jruby.ext.openssl.x509store.PEMInputOutput;
import org.jruby.ext.openssl.x509store.X509AuxCertificate;
import org.jruby.runtime.Block;
import org.jruby.runtime.ThreadContext;
import org.jruby.runtime.Visibility;
import org.jruby.runtime.builtin.IRubyObject;
import org.jruby.runtime.builtin.Variable;
import org.jruby.runtime.component.VariableEntry;
import org.jruby.util.ByteList;
import org.jruby.util.TypeConverter;

import static org.jruby.ext.openssl.X509._X509;
import static org.jruby.ext.openssl.X509Extension.newExtension;
import static org.jruby.ext.openssl.X509CRL.extensions_to_text;
import static org.jruby.ext.openssl.StringHelper.appendGMTDateTime;
import static org.jruby.ext.openssl.StringHelper.appendLowerHexValue;
import static org.jruby.ext.openssl.StringHelper.lowerHexBytes;
import static org.jruby.ext.openssl.OpenSSL.throwOperationErrorOrOriginal;
import static org.jruby.ext.openssl.util.RubySupport.newError;
import static org.jruby.ext.openssl.util.RubySupport.newString;

/**
 * @author <a href="mailto:ola.bini@ki.se">Ola Bini</a>
 */
public class X509Cert extends RubyObject {
    private static final long serialVersionUID = -6524431607032364369L;
    private static final Logger LOG = Logger.getLogger(X509Cert.class);

    static void createX509Cert(final Ruby runtime, final RubyModule X509, final RubyClass OpenSSLError) {
        RubyClass Certificate = X509.defineClassUnder("Certificate", runtime.getObject(), (r, klass) -> new X509Cert(r, klass));
        X509.defineClassUnder("CertificateError", OpenSSLError, OpenSSLError.getAllocator());
        Certificate.defineAnnotatedMethods(X509Cert.class);
    }

    public X509Cert(Ruby runtime, RubyClass type) {
        super(runtime, type);
    }

    private X509Cert(Ruby runtime) {
        super(runtime, _Certificate(runtime));
    }

    private X509Name subject;
    private X509Name issuer;
    private BigInteger serial;
    private RubyTime not_before;
    private RubyTime not_after;

    private IRubyObject sig_alg;
    private long version;

    private X509Certificate cert;

    private transient PKey public_key; // lazy initialized

    private final List<X509Extension> extensions = new ArrayList<>(4);

    private boolean changed = true;

    final X509AuxCertificate getAuxCert() {
        if ( cert == null ) return null;
        if ( cert instanceof X509AuxCertificate ) {
            return (X509AuxCertificate) cert;
        }
        return new X509AuxCertificate(cert);
    }

    final X509Certificate getCert() {
        return cert;
    }

    public static IRubyObject wrap(Ruby runtime, Certificate cert)
        throws CertificateEncodingException {
        return wrap(runtime.getCurrentContext(), cert);
    }

    static X509Cert wrap(ThreadContext context, Certificate cert)
        throws CertificateEncodingException {
        if (cert instanceof X509Certificate) {
            final X509Cert c = new X509Cert(context.runtime);
            c.initializeFromCert(context, (X509Certificate) cert);
            return c;
        }
        return wrap(context, cert.getEncoded());
    }

    // this is the javax.security counterpart of the previous wrap method
    public static IRubyObject wrap(Ruby runtime, javax.security.cert.Certificate cert)
        throws javax.security.cert.CertificateEncodingException {
        return wrap(runtime.getCurrentContext(), cert.getEncoded());
    }

    static X509Cert wrap(final ThreadContext context, final byte[] encoded) {
        final X509Cert cert = new X509Cert(context.runtime);
        cert.initializeFromEncoded(context, encoded, 0, encoded.length);
        return cert;
    }

    static X509Cert wrap(final ThreadContext context, org.bouncycastle.asn1.x509.Certificate cert) throws IOException {
        return wrap(context, cert.getEncoded());
    }

    // MRI: ossl_x509_load
    @JRubyMethod(meta = true, required = 1)
    public static RubyArray load(final ThreadContext context, final IRubyObject self, final IRubyObject buffer) {
        final Ruby runtime = context.runtime;
        final RubyString str = StringHelper.readInput(context, buffer);
        final ByteList bytes = str.getByteList();
        final Collection<? extends Certificate> certificates;
        try {
            certificates = SecurityHelper.getCertificateFactory("X.509").generateCertificates(
                new ByteArrayInputStream(bytes.unsafeBytes(), bytes.getBegin(), bytes.getRealSize()));
        }
        catch (CertificateException e) {
            throw newCertificateError(runtime, e);
        }

        if (certificates.isEmpty()) throw newCertificateError(runtime, "no certificate");

        final RubyArray result = runtime.newArray();
        try {
            for (Certificate certificate : certificates) result.append(wrap(context, certificate));
        }
        catch (CertificateEncodingException e) {
            throw newCertificateError(runtime, e);
        }
        return result;
    }

    // MRI: ossl_x509_initialize
    @JRubyMethod(name = "initialize", optional = 1, visibility = Visibility.PRIVATE)
    public IRubyObject initialize(final ThreadContext context, final IRubyObject[] args, final Block unusedBlock) {
        checkFrozen();

        if ( args.length == 0 ) {
            this.subject = X509Name.newName(context.runtime);
            this.issuer = X509Name.newName(context.runtime);
            return this;
        }

        final RubyString str = StringHelper.readPossibleDERInput(context, args[0]);
        final ByteList bytes = str.getByteList();
        initializeFromEncoded(context, bytes.unsafeBytes(), bytes.getBegin(), bytes.getRealSize());

        return this;
    }

    private void initializeFromEncoded(final ThreadContext context, final byte[] encoded, final int offset, final int length) {
        X509Certificate cert;
        try {
            cert = parseCertificate(encoded, offset, length);
        }
        catch (CertificateException e) {
            LOG.debug(context.runtime, "failed to parse certificate", e);

            final byte[] bytes = StringHelper.readX509PEM(encoded, offset, length);
            try {
                cert = parseCertificate(bytes, 0, bytes.length);
            }
            catch (CertificateException pemException) {
                throw newCertificateError(context.runtime, pemException);
            }
        }

        initializeFromCert(context, cert);
    }

    private static X509Certificate parseCertificate(final byte[] encoded, final int offset, final int length)
        throws CertificateException {
        return (X509Certificate) SecurityHelper.getCertificateFactory("X.509")
                .generateCertificate(new ByteArrayInputStream(encoded, offset, length));
    }

    private void initializeFromCert(final ThreadContext context, final X509Certificate cert) {
        final Ruby runtime = context.runtime;

        if ( cert == null ) {
            throw newCertificateError(runtime, (String) null);
        }

        this.cert = cert;
        this.public_key = null;
        this.serial = cert.getSerialNumber();
        this.not_before = toUtcTime(context, RubyTime.newTime(runtime, cert.getNotBefore().getTime()));
        this.not_after = toUtcTime(context, RubyTime.newTime(runtime, cert.getNotAfter().getTime()));
        this.subject = X509Name.newName(runtime, cert.getSubjectX500Principal());
        this.issuer = X509Name.newName(runtime, cert.getIssuerX500Principal());
        this.version = cert.getVersion() - 1;
        String sigAlgorithm = cert.getSigAlgOID();

        if ( sigAlgorithm == null ) sigAlgorithm = cert.getSigAlgName(); // e.g. SHA256withRSA
        else {
            sigAlgorithm = ASN1.oid2name(runtime, new ASN1ObjectIdentifier(sigAlgorithm), true);
            if (sigAlgorithm == null) {
                sigAlgorithm = "0.0"; // "NULL";
                // for some certificates that MRI parses,
                // we get getSigAlgOID() == getSigAlgName() == "0.0"

                if ( cert.getSigAlgName() != null && ! cert.getSigAlgOID().equals(cert.getSigAlgName()) ) {
                    sigAlgorithm = cert.getSigAlgName(); // not sure if it makes any sense
                }
            }

        } // "hot" path e.g. sha256WithRSAEncryption
        this.sig_alg = RubyString.newString(runtime, sigAlgorithm);

        this.extensions.clear();
        addExtensions(context, cert);
        changed = false;
    }

    private void addExtensions(final ThreadContext context, final X509Certificate cert) {
        try {
            final Extensions extensions = new X509CertificateHolder(cert.getEncoded()).getExtensions();
            if ( extensions == null ) return;

            for ( Enumeration<?> oids = extensions.oids(); oids.hasMoreElements(); ) {
                final ASN1ObjectIdentifier oid = (ASN1ObjectIdentifier) oids.nextElement();
                final Extension extension = extensions.getExtension(oid);
                this.extensions.add(newExtension(context.runtime, oid, extension.getExtnValue(), extension.isCritical()));
            }
        }
        catch (IOException|CertificateEncodingException e) {
            throw newCertificateError(context.runtime, e);
        }
    }

    private static RubyClass _CertificateError(final Ruby runtime) {
        return _X509(runtime).getClass("CertificateError");
    }

    static RubyClass _Certificate(final Ruby runtime) {
        return _X509(runtime).getClass("Certificate");
    }

    public static RaiseException newCertificateError(final Ruby runtime, Exception e) {
        return newError(runtime, _CertificateError(runtime), e);
    }

    static RaiseException newCertificateError(final Ruby runtime, String msg) {
        return newError(runtime, _CertificateError(runtime), msg);
    }

    static RaiseException newCertificateError(final Ruby runtime, String msg, Exception e) {
        return newError(runtime, _CertificateError(runtime), msg, e);
    }

    // MRI: ossl_x509_copy
    @Override
    @JRubyMethod(visibility = Visibility.PRIVATE)
    public IRubyObject initialize_copy(IRubyObject obj) {
        if ( this == obj ) return this;

        checkFrozen();
        final Ruby runtime = getRuntime();
        if ( !(obj instanceof X509Cert) ) {
            throw runtime.newTypeError(obj, _Certificate(runtime));
        }
        super.initialize_copy(obj);

        final X509Cert other = (X509Cert) obj;

        this.subject = copyName(runtime, other.subject);
        this.issuer = copyName(runtime, other.issuer);
        this.serial = other.serial;
        this.not_before = copyTime(runtime, other.not_before);
        this.not_after = copyTime(runtime, other.not_after);
        this.sig_alg = other.sig_alg == null ? null : other.sig_alg.dup();
        this.version = other.version;
        this.cert = copyCertificate(runtime, other.cert);
        this.public_key = other.public_key == null ? null : (PKey) other.public_key.dup();

        this.extensions.clear();
        for ( X509Extension ext : other.extensions ) {
            this.extensions.add(X509Extension.copy(runtime, ext));
        }

        this.changed = other.changed;

        return this;
    }

    private static X509Name copyName(final Ruby runtime, final X509Name name) {
        return name == null ? null : X509Name.newName(runtime, name.getX500Name());
    }

    private static RubyTime copyTime(final Ruby runtime, final RubyTime time) {
        return time == null ? null : RubyTime.newTime(runtime, time.getJavaDate().getTime());
    }

    private static X509Certificate copyCertificate(final Ruby runtime, final X509Certificate cert) {
        if ( cert == null ) return null;
        try {
            final ByteArrayInputStream bis = new ByteArrayInputStream(cert.getEncoded());
            return (X509Certificate) SecurityHelper.getCertificateFactory("X.509").generateCertificate(bis);
        }
        catch (CertificateException e) {
            throw newCertificateError(runtime, e);
        }
    }

    // MRI: ossl_x509_to_der
    @JRubyMethod
    public IRubyObject to_der() {
        if ( cert == null ) {
            throw newCertificateError(getRuntime(), "illegal zero content");
        }
        try {
            return newString(getRuntime(), cert.getEncoded());
        }
        catch (CertificateEncodingException ex) {
            throw newCertificateError(getRuntime(), ex);
        }
    }

    // MRI: ossl_x509_tbs_bytes
    @JRubyMethod
    public IRubyObject tbs_bytes() {
        if ( cert == null ) {
            throw newCertificateError(getRuntime(), "no certificate");
        }

        final SubjectPublicKeyInfo publicKeyInfo = getSubjectPublicKeyInfo();

        try {
            return newString(getRuntime(), buildTBSCertificate(publicKeyInfo));
        }
        catch (IOException|CertificateEncodingException ex) {
            throw newCertificateError(getRuntime(), ex);
        }
    }

    private byte[] buildTBSCertificate(final SubjectPublicKeyInfo publicKeyInfo)
        throws IOException, CertificateEncodingException {

        final TBSCertificate certTBS =
            new X509CertificateHolder(cert.getEncoded()).toASN1Structure().getTBSCertificate();

        final ASN1EncodableVector vec = new ASN1EncodableVector(10);
        if ( version != 0 ) vec.add(new DERTaggedObject(true, 0, new ASN1Integer(version)));
        vec.add(new ASN1Integer(getSerial()));
        vec.add(certTBS.getSignature());
        vec.add(issuer == null ? certTBS.getIssuer() : issuer.getX500Name());
        vec.add(ASN1Shim.newValidity(
            new Time(not_before != null ? not_before.getJavaDate() : new Date(0)),
            new Time(not_after != null ? not_after.getJavaDate() : new Date(0)))
        );
        vec.add(subject == null ? certTBS.getSubject() : subject.getX500Name());
        vec.add(publicKeyInfo);

        if ( certTBS.getIssuerUniqueId() != null ) {
            vec.add(new DERTaggedObject(false, 1, certTBS.getIssuerUniqueId()));
        }
        if ( certTBS.getSubjectUniqueId() != null ) {
            vec.add(new DERTaggedObject(false, 2, certTBS.getSubjectUniqueId()));
        }
        if ( extensions.size() > 0 ) {
            final ASN1EncodableVector extVec = new ASN1EncodableVector(extensions.size());
            for ( X509Extension ext : extensions ) extVec.add(ext.toASN1Sequence());
            vec.add(new DERTaggedObject(true, 3, new DLSequence(extVec)));
        }

        return new DLSequence(vec).getEncoded(ASN1Encoding.DER);
    }

    // MRI: ossl_x509_eq
    @Override
    @JRubyMethod(name = "==")
    public IRubyObject op_equal(ThreadContext context, IRubyObject obj) {
        return equalImpl(context.runtime, obj);
    }

    private IRubyObject equalImpl(final Ruby runtime, IRubyObject obj) {
        if ( this == obj ) return runtime.getTrue();
        if ( obj instanceof X509Cert ) {
            final X509Certificate cert = this.cert;
            final X509Certificate otherCert = ((X509Cert) obj).cert;
            if ( cert == null || otherCert == null ) return runtime.getFalse();

            final boolean equal;
            try {
                equal = Arrays.equals(cert.getEncoded(), otherCert.getEncoded());
            }
            catch (CertificateEncodingException e) {
                throw newCertificateError(runtime, e);
            }
            return runtime.newBoolean(equal);
        }
        return runtime.getFalse();
    }

    @Override
    public IRubyObject eql_p(IRubyObject obj) {
        return equalImpl(getRuntime(), obj);
    }

    // MRI: ossl_x509_to_pem
    @JRubyMethod(name = {"to_pem", "to_s"})
    public IRubyObject to_pem() {
        if ( cert == null ) {
            throw newCertificateError(getRuntime(), "illegal zero content");
        }
        final StringWriter str = new StringWriter();
        try {
            PEMInputOutput.writeX509Certificate(str, getAuxCert());
            return getRuntime().newString( str.toString() );
        }
        catch (IOException ex) {
            throw getRuntime().newIOErrorFromException(ex);
        }
    }

    // MRI: ossl_x509_to_text
    @JRubyMethod
    public IRubyObject to_text(final ThreadContext context) {
        final Ruby runtime = context.runtime;
        final char[] S20 = StringHelper.S20;
        final StringBuilder text = new StringBuilder(240);

        text.append("Certificate:\n");
        text.append(S20,0,4).append("Data:\n");
        text.append(S20,0,8).append("Version: ").append( version + 1 ).
             append(" (0x").append( Long.toHexString(version) ).append(")\n");
        // <= 0x1122334455667788 printed on same line as :
        // Serial Number: 1234605616436508552 (0x1122334455667788)
        // but 0x112233445566778899 ends up :
        // Serial Number:
        //      11:22:33:44:55:66:77:88:99
        text.append(S20,0,8).append("Serial Number:");
        if ( serial == null ) {
            text.append(" (Empty)\n");
        }
        else if ( serial.compareTo( new BigInteger("FFFFFFFFFFFFFFFF", 16) ) > 0 ) {
            text.append('\n');
            text.append(S20,0,12).append( lowerHexBytes(serial.toByteArray(), 1) ).append('\n');
        }
        else {
            text.append(' ').append(serial.toString(10)).append(' ');
            text.append('(').append("0x").append(serial.toString(16)).append(')').append('\n');
        }

        text.append(S20,0,4).append("Signature Algorithm: ").append( signature_algorithm() ).append('\n');
        //final RubyString issuer = issuer().asString(); ByteList bytes = issuer.getByteList();
        //StringHelper.gsub(runtime, bytes, (byte) '/', (byte) ' ');
        //if ( bytes.charAt(0) == ' ' ) bytes.setBegin(bytes.getBegin() + 1);
        text.append(S20,0,8).append("Issuer: ").append( issuer() ).append('\n');
        text.append(S20,0,8).append("Validity\n");
        text.append(S20,0,12).append("Not Before: ");
        appendGMTDateTime( text, getNotBefore() ).append('\n');
        text.append(S20,0,12).append("Not After : ");
        appendGMTDateTime( text, getNotAfter() ).append('\n');

        text.append(S20,0,8).append("Subject: ").append( subject() ).append('\n');
        text.append(S20,0,8).append("Subject Public Key Info:\n");

        final PublicKey publicKey = getPublicKey();
        if (publicKey == null) {
            text.append(S20,0,12).append("Public Key Algorithm: NULL\n");
        }
        else {
            text.append(S20,0,12).append("Public Key Algorithm: ").append(publicKey.getAlgorithm()).append('\n');

            if (publicKey instanceof RSAPublicKey) {
                final RSAPublicKey rsaKey = ((RSAPublicKey) publicKey);
                text.append(S20,0,16).append("Public-Key: (").append( rsaKey.getModulus().bitLength() ).append(" bit)\n");

                text.append(S20,0,16).append("Modulus:\n");
                appendLowerHexValue(text, rsaKey.getModulus().toByteArray(), 20, 45);

                final BigInteger exponent = rsaKey.getPublicExponent();
                text.append(S20,0,16).append("Exponent: ").append(exponent).
                     append(" (0x").append( exponent.toString(16) ).append(")\n");
            }
            else if (publicKey instanceof DSAPublicKey) {
                final DSAPublicKey dsaKey = ((DSAPublicKey) publicKey);
                text.append(S20,0,16).append("Public-Key: (").append( dsaKey.getY().bitLength() ).append(" bit)\n");

                text.append(S20,0,16).append("TODO: not-implemented (PR HOME-WORK)").append('\n'); // left-TODO
            }
            else { // "EC" or "ECDSA"
                text.append(S20,0,16).append("TODO: not-implemented (PRs WELCOME!)").append('\n'); // left-TODO
            }
        }

        if ( !extensions.isEmpty() ) {
            text.append(S20,0,8).append("X509v3 extensions:\n");
            extensions_to_text(context, extensions, text, 12);
        }

        text.append(S20,0,4).append("Signature Algorithm: ").append( signature_algorithm() ).append('\n');

        final byte[] signature = getSignature();
        if (signature != null) {
            appendLowerHexValue(text, signature, 9, 54);
        }

        return RubyString.newString( runtime, text );
    }

    // MRI: ossl_x509_inspect
    @Override
    @JRubyMethod
    @SuppressWarnings("unchecked")
    public IRubyObject inspect() {
        final ArrayList<Variable<String>> varList = new ArrayList<Variable<String>>(5);
        varList.add(new VariableEntry<String>( "subject", subject().asString().toString() ));
        varList.add(new VariableEntry<String>( "issuer", issuer().asString().toString() ));
        varList.add(new VariableEntry<String>( "serial", serial().asString().toString() ));
        varList.add(new VariableEntry<String>( "not_before", not_before().isNil() ? "nil" : not_before().toString() ));
        varList.add(new VariableEntry<String>( "not_after", not_after().isNil() ? "nil" : not_after().toString() ));

        return ObjectSupport.inspect(this, (List) varList);
    }

    // MRI: ossl_x509_get_version
    @JRubyMethod
    public IRubyObject version() {
        return RubyFixnum.newFixnum(getRuntime(), version);
    }

    // MRI: ossl_x509_set_version
    @JRubyMethod(name = "version=")
    public IRubyObject set_version(final IRubyObject version) {
        final long ver = RubyNumeric.num2long(version);
        if ( ver < 0 ) {
            throw newCertificateError(getRuntime(), "version must be >= 0!");
        }
        if ( ver != this.version ) {
            this.changed = true;
        }
        this.version = ver;
        return version;
    }

    // MRI: ossl_x509_get_signature_algorithm
    @JRubyMethod
    public IRubyObject signature_algorithm() {
        return sig_alg == null ? RubyString.newString(getRuntime(), "NULL") : sig_alg;
    }

    private byte[] getSignature() {
        return cert == null ? null : cert.getSignature();
    }

    BigInteger getSerial() { return serial != null ? serial : BigInteger.ZERO; }

    // MRI: ossl_x509_get_serial
    @JRubyMethod
    public IRubyObject serial() {
        return BN.newBN(getRuntime(), getSerial());
    }

    // MRI: ossl_x509_set_serial
    @JRubyMethod(name = "serial=")
    public IRubyObject set_serial(final IRubyObject serial) {
        if ( serial.isNil() ) {
            throw getRuntime().newTypeError("Can't convert nil into Integer");
        }
        final BigInteger serialInt = BN.asBigInteger(serial);
        if ( ! serialInt.equals(this.serial) ) {
            this.changed = true;
        }
        this.serial = serialInt;
        return serial;
    }

    X509Name getSubject() {
        if ( subject == null ) subject = X509Name.newName(getRuntime());
        return subject;
    }

    // MRI: ossl_x509_get_subject
    @JRubyMethod
    public IRubyObject subject() {
        return getSubject();
    }

    // MRI: ossl_x509_set_subject
    @JRubyMethod(name = "subject=")
    public IRubyObject set_subject(final IRubyObject subject) {
        final Ruby runtime = getRuntime();
        final X509Name name = checkName(runtime, subject);
        if ( ! name.equals(this.subject) ) this.changed = true;
        this.subject = copyName(runtime, name);
        return subject;
    }

    X509Name getIssuer() {
        if ( issuer == null ) issuer = X509Name.newName(getRuntime());
        return issuer;
    }

    // MRI: ossl_x509_get_issuer
    @JRubyMethod
    public IRubyObject issuer() {
        return getIssuer();
    }

    // MRI: ossl_x509_set_issuer
    @JRubyMethod(name = "issuer=")
    public IRubyObject set_issuer(final IRubyObject issuer) {
        final Ruby runtime = getRuntime();
        final X509Name name = checkName(runtime, issuer);
        if ( ! name.equals(this.issuer) ) this.changed = true;
        this.issuer = copyName(runtime, name);
        return issuer;
    }

    // MRI: ossl_x509_get_not_before
    @JRubyMethod
    public IRubyObject not_before() {
        return not_before == null ? getRuntime().getNil() : not_before;
    }

    // MRI: ossl_x509_set_not_before
    @JRubyMethod(name = "not_before=")
    public IRubyObject set_not_before(final ThreadContext context, final IRubyObject time) {
        not_before = toUtcTime(context, time);
        changed = true;
        return time;
    }

    DateTime getNotBefore() {
        return not_before == null ? null : not_before.getDateTime();
    }

    // MRI: ossl_x509_get_not_after
    @JRubyMethod
    public IRubyObject not_after() {
        return not_after == null ? getRuntime().getNil() : not_after;
    }

    // MRI: ossl_x509_set_not_after
    @JRubyMethod(name = "not_after=")
    public IRubyObject set_not_after(final ThreadContext context, final IRubyObject time) {
        not_after = toUtcTime(context, time);
        changed = true;
        return time;
    }

    DateTime getNotAfter() {
        return not_after == null ? null : not_after.getDateTime();
    }

    static RubyTime toUtcTime(ThreadContext context, IRubyObject value) {
        if (!(value instanceof RubyTime)) {
            long seconds = RubyNumeric.num2long(TypeConverter.convertToInteger(context, value, 0));
            value = RubyTime.newTime(context.runtime, seconds * 1000);
        }

        final IRubyObject utc = value.callMethod(context, "getutc");
        if (!(utc instanceof RubyTime)) {
            throw context.runtime.newTypeError(utc, context.runtime.getTime());
        }
        final RubyTime time = (RubyTime) utc;
        time.setMicroseconds(0);
        return time;
    }

    // MRI: ossl_x509_get_public_key
    @JRubyMethod
    public IRubyObject public_key(final ThreadContext context) {
        if ( public_key == null ) initializePublicKey();
        return public_key;
    }

    // MRI: ossl_x509_set_public_key
    @JRubyMethod(name = "public_key=")
    public IRubyObject set_public_key(IRubyObject public_key) {
        final PKey pkey = checkPKey(getRuntime(), public_key);
        if ( ! pkey.equals(this.public_key) ) {
            this.changed = true;
        }
        return this.public_key = pkey;
    }

    private PublicKey getPublicKey() {
        if (public_key == null) {
            return cert == null ? null : cert.getPublicKey();
        }
        return public_key.getPublicKey();
    }

    private void initializePublicKey() {
        if ( cert == null ) {
            throw newCertificateError(getRuntime(), "no certificate");
        }
        this.public_key = PKey.newInstance(getRuntime(), cert.getPublicKey());
    }

    // MRI: ossl_x509_sign
    @JRubyMethod
    public IRubyObject sign(final ThreadContext context, final IRubyObject key, final IRubyObject digest) {
        final Ruby runtime = context.runtime;

        final PKey pkey = checkPKey(runtime, key);
        final PrivateKey privateKey = checkPrivateKey(runtime, pkey);

        // Have to obey some artificial constraints of the OpenSSL implementation. Stupid.
        final String keyAlg = pkey.getAlgorithm();
        final String digAlg; final String digName;
        if (digest.isNil() && PKeyEdDSA.isEdDSAAlgorithm(keyAlg)) {
            // PureEdDSA (Ed25519/Ed448) — no digest needed
            digAlg = null; digName = null;
        }
        else if (digest instanceof Digest) {
            digAlg = ((Digest) digest).getShortAlgorithm();
            digName = ((Digest) digest).getName();
        }
        else if (digest instanceof RubyString) {
            digAlg = digest.asJavaString(); digName = null;
        }
        else { // MRI: TypeError: wrong argument type nil (expected OpenSSL/Digest)
            throw runtime.newTypeError(digest, Digest._Digest(runtime));
        }

        if( digAlg != null &&
            ( ( "DSA".equalsIgnoreCase(keyAlg) && "MD5".equalsIgnoreCase(digAlg) ) ||
              ( "RSA".equalsIgnoreCase(keyAlg) && "DSS1".equals(digName) ) ) ) {
            throw newCertificateError(runtime, "signature_algorithm not supported");
        }

        final X509v3CertificateBuilder builder = newCertificateBuilder();
        for (X509Extension ext : uniqueExtensions(runtime)) {
            try {
                final byte[] bytes = ext.getRealValueEncoded();
                builder.addExtension(ext.getRealObjectID(), ext.isRealCritical(), bytes);
            }
            catch (IOException e) {
                throw newCertificateError(runtime, "invalid extension (" + e.getMessage() + ")", e);
            }
        }

        final String signatureAlg = (digAlg == null) ? keyAlg : digAlg + "WITH" + keyAlg;
        final X509CertificateHolder certHolder;
        try {
            final JcaContentSignerBuilder signerBuilder = new JcaContentSignerBuilder(signatureAlg);
            // pin the provider - the default helper signs on any registered provider
            final Provider provider = SecurityHelper.getSecurityProvider();
            if (provider != null) signerBuilder.setProvider(provider);
            ContentSigner signer = signerBuilder.build(privateKey);
            certHolder = builder.build(signer);
        } catch (OperatorCreationException e) {
            final Exception cause = (e.getCause() instanceof Exception) ? (Exception) e.getCause() : e;
            throw newCertificateError(runtime, "cannot create signer: " + cause.getMessage(), cause);
        } catch (IllegalStateException e) {
            // e.g. "not all mandatory fields set in V3 TBScertificate generator"
            throw newCertificateError(runtime, "could not generate certificate", e);
        } catch (RuntimeException e) {
            throw newCertificateError(runtime, e);
        } catch (Throwable ex) {
            return throwOperationErrorOrOriginal(runtime, ex);
        }

        try {
            this.cert = (X509Certificate)
                    SecurityHelper.getCertificateFactory("X.509").
                            generateCertificate(new ByteArrayInputStream(certHolder.getEncoded()));
        } catch (IOException|CertificateException e) {
            throw newCertificateError(runtime, "could not re-generate certificate", e);
        }

        String name = ASN1Registry.o2a(certHolder.getSignatureAlgorithm().getAlgorithm());
        if ( name == null ) name = cert.getSigAlgOID();
        this.sig_alg = runtime.newString(name);
        this.changed = false;
        return this;
    }

    private SubjectPublicKeyInfo getSubjectPublicKeyInfo() {
        final PublicKey pubKey = getPublicKey();
        if ( pubKey == null ) {
            throw newCertificateError(getRuntime(), "invalid public key data");
        }
        try {
            return SubjectPublicKeyInfo.getInstance(pubKey.getEncoded());
        } catch (Exception e) {
            throw newCertificateError(getRuntime(), "invalid public key data", e);
        }
    }

    private X509v3CertificateBuilder newCertificateBuilder() {
        return new X509v3CertificateBuilder(
                issuer == null ? null : issuer.getX500Name(),
                getSerial().abs(),
                not_before != null ? not_before.getJavaDate() : new Date(0),
                not_after != null ? not_after.getJavaDate() : new Date(0),
                subject == null ? null : subject.getX500Name(),
                getSubjectPublicKeyInfo()
        );
    }

    // MRI: ossl_x509_verify
    @JRubyMethod
    public RubyBoolean verify(final IRubyObject key) {
        final Ruby runtime = getRuntime();
        final PKey pkey = checkPKey(runtime, key);

        if ( cert == null ) {
            throw newCertificateError(runtime, "unknown signature algorithm");
        }
        if ( changed ) return runtime.getFalse();

        final PublicKey publicKey = pkey.getPublicKey();
        if ( publicKey == null ) return runtime.getFalse();

        try {
            SecurityHelper.verify(cert, publicKey);
            return runtime.getTrue();
        }
        catch (CertificateException e) {
            LOG.debugStack(runtime, "verify", e);
            throw newCertificateError(runtime, e);
        }
        catch (NoSuchAlgorithmException e) {
            LOG.debugStack(runtime, null, e);
            throw newCertificateError(runtime, e);
        }
        catch (SignatureException|InvalidKeyException e) {
            LOG.debug(runtime, "verify failed", e);
            return runtime.getFalse();
        }
        catch (Throwable ex) {
            return throwOperationErrorOrOriginal(runtime, ex);
        }
    }

    // MRI: ossl_x509_check_private_key
    @JRubyMethod
    public RubyBoolean check_private_key(final IRubyObject key) {
        final Ruby runtime = getRuntime();
        final PKey pkey = checkPKey(runtime, key);
        checkPrivateKey(runtime, pkey);

        final PublicKey certPublicKey = getPublicKey();
        if ( certPublicKey == null ) return runtime.getFalse();
        return runtime.newBoolean(certPublicKey.equals(pkey.getPublicKey()));
    }

    // MRI: ossl_x509_get_extensions
    @JRubyMethod
    public RubyArray extensions() {
        @SuppressWarnings("unchecked")
        final List<IRubyObject> extensions = (List) this.extensions;
        return getRuntime().newArray( extensions );
    }

    // MRI: ossl_x509_set_extensions
    @JRubyMethod(name = "extensions=")
    public IRubyObject set_extensions(final IRubyObject array) {
        final Ruby runtime = getRuntime();
        if ( !(array instanceof RubyArray) ) {
            throw runtime.newTypeError(array, runtime.getArray());
        }
        final RubyArray ary = (RubyArray) array;
        final List<X509Extension> copies = new ArrayList<>(ary.size());
        for ( int i = 0; i < ary.size(); i++ ) {
            copies.add(copyExtension(runtime, ary.eltInternal(i)));
        }
        changed = true;
        extensions.clear();
        extensions.addAll(copies);
        return array;
    }

    // MRI: ossl_x509_add_extension
    @JRubyMethod
    public IRubyObject add_extension(final IRubyObject ext) {
        final X509Extension copy = copyExtension(getRuntime(), ext);
        changed = true;
        extensions.add(copy);
        return ext;
    }

    private static X509Name checkName(final Ruby runtime, final IRubyObject obj) {
        if ( !(obj instanceof X509Name) ) {
            throw runtime.newTypeError(obj, X509Name._Name(runtime));
        }
        return (X509Name) obj;
    }

    private static PKey checkPKey(final Ruby runtime, final IRubyObject obj) {
        if ( !(obj instanceof PKey) ) {
            throw runtime.newTypeError(obj, PKey._PKey(runtime).getClass("PKey"));
        }
        return (PKey) obj;
    }

    private static PrivateKey checkPrivateKey(final Ruby runtime, final PKey pkey) {
        final PrivateKey privateKey = pkey.getPrivateKey();
        if ( privateKey == null ) {
            throw runtime.newArgumentError("private key is needed");
        }
        return privateKey;
    }

    private static X509Extension copyExtension(final Ruby runtime, final IRubyObject obj) {
        if ( !(obj instanceof X509Extension) ) {
            throw runtime.newTypeError(obj, X509Extension._Extension(runtime));
        }
        final X509Extension ext = (X509Extension) obj;
        if ( ext.getRealObjectID() == null ) {
            throw newCertificateError(runtime, "invalid extension: missing OID");
        }
        return X509Extension.copy(runtime, ext);
    }

    private Collection<X509Extension> uniqueExtensions(final Ruby runtime) {
        final Map<ASN1ObjectIdentifier, X509Extension> unique =
            new LinkedHashMap<ASN1ObjectIdentifier, X509Extension>();

        for ( X509Extension current : this.extensions ) {

            final ASN1ObjectIdentifier oid = current.getRealObjectID();
            if ( oid == null ) {
                throw newCertificateError(runtime, "invalid extension: missing OID");
            }
            final X509Extension existing = unique.get( oid );
            if ( existing == null ) {
                unique.put( oid, current ); continue;
            }

            // NOTE: dealing with Java API limits here since it does not
            // handle multiple OID mappings to a sequence out of the box

            // commonly used e.g. with subjectAltName || issuserAltName :
            if ( "2.5.29.17".equals( oid.getId() ) || "2.5.29.18".equals( oid.getId() ) ) {
                final ASN1EncodableVector vec = new ASN1EncodableVector();
                try {
                    GeneralName[] n1 = extRealNames(existing);
                    for ( int i = 0; i < n1.length; i++ ) vec.add( n1[i] );
                    GeneralName[] n2 = extRealNames(current);
                    for ( int i = 0; i < n2.length; i++ ) vec.add( n2[i] );

                    GeneralNames nn = GeneralNames.getInstance(new DLSequence(vec));
                    final X509Extension existingDup = existing.clone();
                    existingDup.setRealValue( nn );
                    unique.put( oid, existingDup );
                } catch (IOException | IllegalArgumentException ex) {
                    throw newCertificateError(runtime, ex);
                }
                continue;
            }

            // TODO do we need special care for any others here ?!?

            final ASN1EncodableVector vec = new ASN1EncodableVector();
            try {
                final ASN1Encodable existingValue = existing.getRealValue();
                if ( existingValue instanceof ASN1Sequence ) {
                    final ASN1Sequence seq = (ASN1Sequence) existingValue;
                    for ( int i = 0; i < seq.size(); i++ ) {
                        vec.add( seq.getObjectAt(i) );
                    }
                }
                else {
                    vec.add(existingValue);
                }
                vec.add( current.getRealValue() );

                // existing.setRealValue( new DLSequence(vec) );
                final X509Extension existingDup = existing.clone();
                existingDup.setRealValue( new DLSequence(vec) );
                unique.put( oid, existingDup );
            } catch (IOException | IllegalArgumentException ex) {
                throw newCertificateError(runtime, ex);
            }

        }
        return unique.values();
    }

    private static GeneralName[] extRealNames(final X509Extension extension) throws IOException {
        final ASN1Encodable value = extension.getRealValue();
        if ( value instanceof GeneralName ) {
            return new GeneralName[] { (GeneralName) value };
        }
        final GeneralNames names = GeneralNames.getInstance( value );
        if ( names == null ) {
            throw new IllegalArgumentException("invalid GeneralNames extension value");
        }
        return names.getNames();
    }

    @Override
    public Object toJava(Class target) {
        // NOTE: isAssignableFrom(X509AuxCertificate) so that target == X509AuxCertificate works
        // (Aux is a subclass - isAssignableFrom(X509Certificate) would miss it)
        if ( target.isAssignableFrom(X509AuxCertificate.class) ) {
            if ( target == X509AuxCertificate.class ) return getAuxCert();
            return cert;
        }
        return super.toJava(target);
    }

}// X509Cert
