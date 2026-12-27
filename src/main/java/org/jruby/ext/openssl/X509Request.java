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

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.io.IOException;
import java.io.StringWriter;
import java.math.BigInteger;

import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.PrivateKey;
import java.security.PublicKey;

import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.pkcs.Attribute;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;

import org.bouncycastle.operator.DefaultSignatureAlgorithmIdentifierFinder;
import org.jruby.Ruby;
import org.jruby.RubyArray;
import org.jruby.RubyClass;
import org.jruby.RubyModule;
import org.jruby.RubyObject;
import org.jruby.RubyNumeric;
import org.jruby.RubyString;
import org.jruby.anno.JRubyMethod;
import org.jruby.exceptions.RaiseException;
import org.jruby.ext.openssl.log.Logger;
import org.jruby.ext.openssl.impl.ASN1Registry;
import org.jruby.ext.openssl.x509store.PEMInputOutput;
import org.jruby.runtime.Arity;
import org.jruby.runtime.ThreadContext;
import org.jruby.runtime.builtin.IRubyObject;
import org.jruby.runtime.Visibility;

import org.jruby.ext.openssl.impl.PKCS10Request;

import static org.jruby.ext.openssl.OpenSSL.*;
import static org.jruby.ext.openssl.X509._X509;
import static org.jruby.ext.openssl.PKey.supportedSignatureAlgorithm;
import static org.jruby.ext.openssl.util.RubySupport.newError;
import static org.jruby.ext.openssl.util.RubySupport.newString;

/**
 * @author <a href="mailto:ola.bini@ki.se">Ola Bini</a>
 */
public class X509Request extends RubyObject {
    private static final long serialVersionUID = -2886532636278901502L;
    private static final Logger LOG = Logger.getLogger(X509Request.class);

    public static void createRequest(final Ruby runtime, final RubyModule X509, final RubyClass OpenSSLError) {
        RubyClass _Request = X509.defineClassUnder("Request", runtime.getObject(), (r, klass) -> new X509Request(r, klass));
        X509.defineClassUnder("RequestError", OpenSSLError, OpenSSLError.getAllocator());
        _Request.defineAnnotatedMethods(X509Request.class);
    }

    static RubyClass _Request(final Ruby runtime) {
        return (RubyClass) _X509(runtime).getConstantAt("Request");
    }

    static RubyClass _RequestError(final Ruby runtime) {
        return (RubyClass) _X509(runtime).getConstantAt("RequestError");
    }

    private X509Name subject;
    private PKey public_key;
    private long version = -1;
    private final List<X509Attribute> attributes;

    private transient PKCS10Request request;

    public X509Request(Ruby runtime, RubyClass type) {
        super(runtime, type);
        attributes = new ArrayList<>(4);
    }

    // MRI: ossl_x509req_initialize
    @JRubyMethod(name = "initialize", rest = true, visibility = Visibility.PRIVATE)
    public IRubyObject initialize(final ThreadContext context, final IRubyObject[] args) {
        checkFrozen();

        final Ruby runtime = context.runtime;
        if ( Arity.checkArgumentCount(runtime, args, 0, 1) == 0 ) return this;

        final byte[] bytes = StringHelper.readX509PEM(context, args[0]);
        final PKCS10Request parsed;
        try {
            parsed = new PKCS10Request(bytes);
        }
        catch (RuntimeException e) {
            LOG.debugStack(runtime, null, e);
            throw newRequestError(runtime, "invalid certificate request data", e);
        }

        final PublicKey publicKey;
        try {
            publicKey = parsed.generatePublicKey();
        }
        catch (IOException | GeneralSecurityException | RuntimeException e) {
            throw newRequestError(runtime, e);
        }
        final PKey pkey = PKey.newInstance(runtime, publicKey);
        final X509Name subj = parsed.getSubject() == null ? null : X509Name.newName(runtime, parsed.getSubject());

        final Attribute[] attrs = parsed.getAttributes();
        final List<X509Attribute> parsedAttrs = new ArrayList<>(attrs != null ? attrs.length : 0);
        if ( attrs != null ) {
            try {
                for ( final Attribute attr : attrs ) {
                    final ASN1ObjectIdentifier type = attr.getAttrType();
                    final ASN1Set values = attr.getAttrValues();
                    parsedAttrs.add( X509Attribute.newAttribute(runtime, type, values) );
                }
            }
            catch (IOException e) {
                throw newRequestError(runtime, e);
            }
        }

        this.request = parsed;
        this.public_key = pkey;
        this.subject = subj;
        this.version = -1;
        this.attributes.clear();
        this.attributes.addAll(parsedAttrs);

        return this;
    }

    // MRI: ossl_x509req_copy
    @Override
    @JRubyMethod(visibility = Visibility.PRIVATE)
    public IRubyObject initialize_copy(IRubyObject obj) {
        checkFrozen();
        if ( this == obj ) return this;

        final Ruby runtime = getRuntime();
        if ( !(obj instanceof X509Request) ) {
            throw runtime.newTypeError(obj, _Request(runtime));
        }
        final X509Request that = (X509Request) obj;

        this.subject = X509Cert.copyName(runtime, that.subject);
        this.public_key = that.public_key == null ? null : (PKey) that.public_key.dup();
        this.version = that.version;

        this.attributes.clear();
        for ( X509Attribute attribute : that.attributes ) {
            this.attributes.add( X509Attribute.copy(runtime, attribute) );
        }

        final PKCS10Request request = that.request;
        if ( request != null && request.isSigned() ) {
            this.request = new PKCS10Request(request.toASN1Structure());
        }
        else {
            this.request = null;
        }

        return this;
    }

    private PKCS10Request requireSignedRequest(final Ruby runtime) {
        if ( request == null || !request.isSigned() ) {
            throw newRequestError(runtime, "illegal zero content");
        }
        return request;
    }

    // MRI: ossl_x509req_to_pem
    @JRubyMethod(name = { "to_pem", "to_s" })
    public RubyString to_pem() {
        final Ruby runtime = getRuntime();
        final PKCS10Request signed = requireSignedRequest(runtime);
        StringWriter writer = new StringWriter();
        try {
            PEMInputOutput.writeX509Request(writer, signed);
            return runtime.newString( writer.toString() );
        }
        catch (IOException e) {
            throw newRequestError(runtime, e);
        }
    }

    // MRI: ossl_x509req_to_der
    @JRubyMethod
    public RubyString to_der() {
        final Ruby runtime = getRuntime();
        try {
            return newString(runtime, toDER(runtime));
        }
        catch (IOException ex) {
            throw newRequestError(runtime, ex);
        }
    }

    final byte[] toDER(final Ruby runtime) throws IOException {
        return requireSignedRequest(runtime).toASN1Structure().getEncoded(ASN1Encoding.DER);
    }

    // overridden in lib/openssl/x509.rb
    @Override
    @JRubyMethod(name = "==")
    public IRubyObject op_equal(ThreadContext context, IRubyObject obj) {
        return equalImpl(context.runtime, obj);
    }

    private IRubyObject equalImpl(final Ruby runtime, IRubyObject obj) {
        if (this == obj) return runtime.getTrue();
        if (obj instanceof X509Request) {
            final X509Request other = (X509Request) obj;
            if (request == null || !request.isSigned() || other.request == null || !other.request.isSigned()) {
                return runtime.getFalse();
            }
            boolean equal;
            try {
                equal = Arrays.equals(toDER(runtime), other.toDER(runtime));
            }
            catch (IOException e) {
                throw newRequestError(runtime, e);
            }
            return runtime.newBoolean(equal);
        }
        return runtime.getFalse();
    }

    @Override
    public IRubyObject eql_p(IRubyObject obj) {
        return equalImpl(getRuntime(), obj);
    }

    // MRI: ossl_x509req_to_text
    @JRubyMethod
    public IRubyObject to_text(final ThreadContext context) {
        final Ruby runtime = context.runtime;

        final char[] S20 = StringHelper.S20;
        final StringBuilder text = new StringBuilder(512);

        text.append("Certificate Request:\n");
        text.append(S20, 0, 4).append("Data:\n");

        final long ver;
        if (request != null && request.getVersion() != null) {
            ver = request.getVersion().longValue();
        } else {
            ver = this.version < 0 ? 0 : this.version;
        }
        text.append(S20, 0, 8)
                .append("Version: ").append(ver + 1)
                .append(" (0x").append(Long.toHexString(ver)).append(")\n");

        text.append(S20, 0, 8).append("Subject: ").append(subject()).append('\n');

        text.append(S20, 0, 8).append("Subject Public Key Info:\n");
        final PublicKey publicKey = public_key == null ? null : public_key.getPublicKey();
        if (publicKey != null) {
            text.append(S20, 0, 12).append("Public Key Algorithm: ").append(publicKey.getAlgorithm()).append('\n');
            try {
                final RubyString keyText = public_key.to_text();
                for (CharSequence line : StringHelper.split(keyText, '\n')) {
                    text.append(S20, 0, 16).append(line).append('\n');
                }
            } catch (Exception e) {
                text.append(S20, 0, 16).append("Unable to print public key\n");
            }
        }

        text.append(S20, 0, 8).append("Attributes:\n");
        if (attributes.isEmpty()) {
            text.append(S20, 0, 12).append("(none)\n");
        } else {
            for (final X509Attribute attr : attributes) {
                text.append(S20, 0, 12).append(attr.oid());
                // pad to column 25 after indent, then value
                text.append(S20, 0, 4).append(':');
                final IRubyObject val = attr.value();
                if (val != null && !val.isNil()) text.append(val);
                text.append('\n');
            }
        }

        text.append(S20, 0, 4).append("Signature Algorithm: ").append(getSignatureAlgorithm()).append('\n');

        if (request != null) {
            final byte[] sig = request.getSignatureBytes();
            if (sig != null) { // signature hex dump
                StringHelper.appendLowerHexValue(text, sig, 9, 54);
            }
        }

        return newString(runtime, text);
    }

    // MRI: ossl_x509req_get_version
    @JRubyMethod
    public IRubyObject version() {
        final Ruby runtime = getRuntime();
        if ( request != null ) {
            BigInteger certVersion = request.getVersion();
            if ( certVersion != null ) {
                return runtime.newFixnum( certVersion.longValue() );
            }
        }
        return runtime.newFixnum(version);
    }

    // MRI: ossl_x509req_set_version
    @JRubyMethod(name = "version=")
    public IRubyObject set_version(final ThreadContext context, final IRubyObject version) {
        final long ver = RubyNumeric.num2long(version);
        if ( ver < 0 ) {
            throw newRequestError(context.runtime, "version must be >= 0!");
        }
        if ( ver != 0 ) {
            LOG.warnWithCaller(context.runtime, "version= has no effect on certification request");
        }
        this.version = ver;
        return version;
    }

    // MRI: ossl_x509req_get_subject
    @JRubyMethod
    public IRubyObject subject() {
        final Ruby runtime = getRuntime();
        return subject == null ? X509Name.newName(runtime) : X509Cert.copyName(runtime, subject);
    }

    // MRI: ossl_x509req_set_subject
    @JRubyMethod(name = "subject=")
    public IRubyObject set_subject(final IRubyObject val) {
        final Ruby runtime = getRuntime();
        final X509Name name = X509Cert.checkName(runtime, val);
        final X509Name copy = X509Cert.copyName(runtime, name);
        if ( request != null ) {
            request.setSubject(copy.getX500Name());
        }
        this.subject = copy;
        return val;
    }

    // MRI: ossl_x509req_get_signature_algorithm
    @JRubyMethod
    public IRubyObject signature_algorithm(final ThreadContext context) {
        return context.runtime.newString(getSignatureAlgorithm());
    }

    private String getSignatureAlgorithm() {
        AlgorithmIdentifier signatureAlgId = request == null ? null : request.getSignatureAlgorithm();
        if (signatureAlgId == null) return "NULL";
        final String name = ASN1Registry.o2a(signatureAlgId.getAlgorithm());
        return name == null ? "" : name;
    }

    PKey getPublicKey() {
        return public_key;
    }

    // MRI: ossl_x509req_get_public_key
    @JRubyMethod
    public IRubyObject public_key() {
        if ( public_key == null ) {
            throw newRequestError(getRuntime(), "decode error");
        }
        return public_key;
    }

    // MRI: ossl_x509req_set_public_key
    @JRubyMethod(name = "public_key=")
    public IRubyObject set_public_key(final IRubyObject pkey) {
        final Ruby runtime = getRuntime();
        final PKey key = X509Cert.checkPKey(runtime, pkey);
        final PublicKey pubKey = key.getPublicKey();
        if ( pubKey == null ) {
            throw newRequestError(runtime, "public key missing");
        }
        if ( request != null ) {
            request.setPublicKey(pubKey);
        }
        this.public_key = key;
        return pkey;
    }

    // MRI: ossl_x509req_sign
    @JRubyMethod
    public IRubyObject sign(final ThreadContext context, final IRubyObject key, final IRubyObject _digest) {
        final Ruby runtime = context.runtime;
        final PKey pkey = X509Cert.checkPKey(runtime, key);
        final PrivateKey privateKey = X509Cert.checkPrivateKey(runtime, pkey);

        final AlgorithmIdentifier eddsaAlgId;
        final Digest digest;
        if ( _digest.isNil() && PKeyEdDSA.isEdDSAAlgorithm(pkey.getAlgorithm()) ) {
            eddsaAlgId = new DefaultSignatureAlgorithmIdentifierFinder().find(pkey.getAlgorithm());
            digest = null;
        }
        else {
            eddsaAlgId = null;
            digest = Digest.getDigest(context, _digest);
            supportedSignatureAlgorithm(runtime, _RequestError(runtime), pkey, digest);
        }

        final PublicKey pubKey = public_key == null ? null : public_key.getPublicKey();
        if ( pubKey == null ) {
            throw newRequestError(runtime, "public key not set");
        }

        final X500Name subjectName = (subject == null ? X509Name.newName(runtime) : subject).getX500Name();
        final PKCS10Request newRequest = new PKCS10Request(subjectName, pubKey, newAttributesImpl(context));
        try {
            if ( eddsaAlgId != null ) {
                newRequest.sign(privateKey, eddsaAlgId);
            }
            else {
                newRequest.sign(privateKey, digest.getShortAlgorithm());
            }
            this.request = newRequest;
        }
        catch (InvalidKeyException e) {
            LOG.debug(runtime, "sign invalid key", e);
            throw newRequestError(runtime, e);
        }
        catch (Exception e) {
            LOG.debugStack(runtime, "sign", e);
            throw newRequestError(runtime, e);
        }
        catch (Throwable ex) {
            return throwOperationErrorOrOriginal(runtime, ex);
        }
        return this;
    }

    private List<Attribute> newAttributesImpl(final ThreadContext context) {
        ArrayList<Attribute> attrs = new ArrayList<>(attributes.size());
        for ( X509Attribute attribute : attributes ) {
            attrs.add( newAttributeImpl(context, attribute) );
        }
        return attrs;
    }

    private static Attribute newAttributeImpl(final ThreadContext context, final X509Attribute attribute) {
        try {
            return Attribute.getInstance( attribute.toASN1( context ) );
        }
        catch (IllegalArgumentException e) {
            throw newRequestError(context.runtime, e);
        }
    }

    // MRI: ossl_x509req_verify
    @JRubyMethod
    public IRubyObject verify(final ThreadContext context, final IRubyObject key) {
        final Ruby runtime = context.runtime;
        final PKey pkey = X509Cert.checkPKey(runtime, key);

        if ( request == null || !request.isSigned() ) {
            throw newRequestError(runtime, "request not signed");
        }

        final PublicKey publicKey = pkey.getPublicKey();
        if ( publicKey == null ) return context.fals;

        try {
            return runtime.newBoolean(request.verify(publicKey));
        }
        catch (InvalidKeyException e) {
            LOG.debug(runtime, "verify invalid key", e);
            throw newRequestError(runtime, "invalid key supplied", e);
        }
        catch (Throwable ex) {
            return throwOperationErrorOrOriginal(runtime, ex);
        }
    }

    // MRI: ossl_x509req_get_attributes
    @JRubyMethod
    public IRubyObject attributes() {
        final Ruby runtime = getRuntime();
        final IRubyObject[] copy = new IRubyObject[attributes.size()];
        for ( int i = 0; i < copy.length; i++ ) {
            copy[i] = X509Attribute.copy(runtime, attributes.get(i));
        }
        return RubyArray.newArrayNoCopy(runtime, copy);
    }

    // MRI: ossl_x509req_set_attributes
    @JRubyMethod(name = "attributes=")
    public IRubyObject set_attributes(final ThreadContext context, final IRubyObject attributes) {
        final Ruby runtime = context.runtime;
        if ( !(attributes instanceof RubyArray) ) {
            throw runtime.newTypeError(attributes, runtime.getArray());
        }
        final RubyArray attrs = (RubyArray) attributes;
        final int size = attrs.size();
        // check element types first so TypeError takes precedence over RequestError
        final X509Attribute[] validated = new X509Attribute[size];
        for ( int i = 0; i < size; i++ ) {
            validated[i] = checkAttribute(runtime, attrs.eltInternal(i));
        }
        final List<X509Attribute> copies = new ArrayList<>(size);
        final List<Attribute> bcAttrs = request != null ? new ArrayList<>(size) : null;
        for ( final X509Attribute attr : validated ) {
            final X509Attribute copy = copyAttribute(runtime, attr);
            copies.add(copy);
            if ( bcAttrs != null ) bcAttrs.add(newAttributeImpl(context, copy));
        }
        this.attributes.clear();
        this.attributes.addAll(copies);
        if ( bcAttrs != null ) request.setAttributes(bcAttrs);
        return attributes;
    }

    // MRI: ossl_x509req_add_attribute
    @JRubyMethod
    public IRubyObject add_attribute(final ThreadContext context, final IRubyObject attribute) {
        final Ruby runtime = context.runtime;
        final X509Attribute copy = copyAttribute(runtime, checkAttribute(runtime, attribute));
        final Attribute bcAttr = request != null ? newAttributeImpl(context, copy) : null;
        attributes.add(copy);
        if ( bcAttr != null ) request.addAttribute(bcAttr);
        return attribute;
    }

    private static X509Attribute checkAttribute(final Ruby runtime, final IRubyObject obj) {
        if ( !(obj instanceof X509Attribute) ) {
            throw runtime.newTypeError(obj, X509Attribute._Attribute(runtime));
        }
        return (X509Attribute) obj;
    }

    private static X509Attribute copyAttribute(final Ruby runtime, final X509Attribute attr) {
        if ( !attr.isInitialized() ) {
            throw newRequestError(runtime, "invalid attribute: missing OID or value");
        }
        return X509Attribute.copy(runtime, attr);
    }

    private static RaiseException newRequestError(Ruby runtime, String message) {
        return newError(runtime, _RequestError(runtime), message);
    }

    private static RaiseException newRequestError(Ruby runtime, Exception e) {
        return newError(runtime, _RequestError(runtime), e);
    }

    private static RaiseException newRequestError(Ruby runtime, String message, Exception cause) {
        return newError(runtime, _RequestError(runtime), message, cause);
    }

}// X509Request
