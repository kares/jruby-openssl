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

import java.io.IOException;
import java.lang.reflect.Field;
import java.math.BigInteger;
import java.util.Arrays;
import java.util.Hashtable;
import java.util.Map;

import org.bouncycastle.asn1.ASN1BitString;
import org.bouncycastle.asn1.ASN1Boolean;
import org.bouncycastle.asn1.ASN1Encodable;
import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Enumerated;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.DERIA5String;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1OctetString;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.ASN1String;
import org.bouncycastle.asn1.ASN1TaggedObject;
import org.bouncycastle.asn1.BERTags;
import org.bouncycastle.asn1.DEROctetString;
import org.bouncycastle.asn1.DERUniversalString;
import org.bouncycastle.asn1.DLSequence;
import org.bouncycastle.asn1.x500.AttributeTypeAndValue;
import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLDistPoint;
import org.bouncycastle.asn1.x509.DistributionPoint;
import org.bouncycastle.asn1.x509.DistributionPointName;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.AccessDescription;
import org.bouncycastle.asn1.x509.AuthorityInformationAccess;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.GeneralSubtree;
import org.bouncycastle.asn1.x509.NameConstraints;
import org.bouncycastle.util.encoders.Hex;

import org.jruby.Ruby;
import org.jruby.RubyArray;
import org.jruby.RubyClass;
import org.jruby.RubyModule;
import org.jruby.RubyObject;
import org.jruby.RubyString;
import org.jruby.anno.JRubyMethod;
import org.jruby.exceptions.RaiseException;
import org.jruby.ext.openssl.log.Logger;
import org.jruby.ext.openssl.shim.ASN1Shim;
import org.jruby.runtime.Arity;
import org.jruby.runtime.ThreadContext;
import org.jruby.runtime.Visibility;
import org.jruby.runtime.builtin.IRubyObject;
import org.jruby.util.ByteList;
import org.jruby.util.ConvertBytes;

import static org.jruby.ext.openssl.ASN1._ASN1;
import static org.jruby.ext.openssl.X509._X509;
import static org.jruby.ext.openssl.OpenSSL.*;
import static org.jruby.ext.openssl.util.RubySupport.newError;
import static org.jruby.ext.openssl.util.RubySupport.newString;

/**
 * OpenSSL::X509::Extension
 * @author kares
 */
public class X509Extension extends RubyObject {
    private static final long serialVersionUID = 6463713017143658305L;
    private static final Logger LOG = Logger.getLogger(X509Extension.class);

    static void createX509Extension(final Ruby runtime, final RubyModule X509, final RubyClass OpenSSLError) { // OpenSSL::X509
        X509.defineClassUnder("ExtensionError", OpenSSLError, OpenSSLError.getAllocator());
        RubyClass _Extension = X509.defineClassUnder("Extension", runtime.getObject(), (r, klass) -> new X509Extension(r, klass));
        _Extension.defineAnnotatedMethods(X509Extension.class);

        X509ExtensionFactory.createX509ExtensionFactory(runtime, X509);
    }

    private ASN1ObjectIdentifier objectID;
    private Object value;
    private boolean critical;

    protected X509Extension(Ruby runtime, RubyClass type) {
        super(runtime, type);
    }

    static RubyClass _Extension(final Ruby runtime) {
        return _X509(runtime).getClass("Extension");
    }


    static X509Extension newExtension(final ThreadContext context,
        final String oid, final java.security.cert.X509Extension ext,
        final boolean critical)
        throws IOException {

        final byte[] extValue = ext.getExtensionValue(oid); // DER encoded
        // TODO: wired. J9 returns null for an OID given in getNonCriticalExtensionOIDs()
        if ( extValue == null ) {
            LOG.warn(context.runtime, "getExtensionValue returns null for '"+ oid +"'");
            return null;
        }

        final Ruby runtime = context.runtime;
        final ASN1Encodable value = ASN1.readObject(extValue);
        return newExtension(runtime, ASN1.getObjectID(runtime, oid), value, critical);
    }

    static X509Extension[] newExtension(final ThreadContext context,
        final String oid, final byte[] extValue, final boolean critical)
        throws IOException {

        final Ruby runtime = context.runtime;
        final ASN1ObjectIdentifier objectId = ASN1.getObjectID(runtime, oid);
        final ASN1Encodable value = ASN1.readObject(extValue);

        return new X509Extension[] { newExtension(runtime, objectId, value, critical) };
    }

    static X509Extension newExtension(final Ruby runtime, ASN1ObjectIdentifier objectId,
        final ASN1Encodable value, final boolean critical) {
        X509Extension ext = new X509Extension(runtime, _Extension(runtime));
        ext.setRealObjectID(objectId);
        ext.setRealValue(value);
        ext.setRealCritical(critical);
        return ext;
    }

    static X509Extension newExtension(final Ruby runtime, ASN1ObjectIdentifier objectId,
        final Extension extension) {
        return newExtension(runtime, objectId, extension.getExtnValue(), extension.isCritical());
    }

    static X509Extension copy(final Ruby runtime, final X509Extension extension) {
        final X509Extension copy = new X509Extension(runtime, _Extension(runtime));
        copy.setRealObjectID(extension.getRealObjectID());
        copy.setRealCritical(extension.isRealCritical());
        try {
            copy.value = extension.getRealValueEncoded().clone();
        } catch (IOException e) {
            throw newExtensionError(runtime, e);
        }
        return copy;
    }

    static X509Extension copyExtension(final Ruby runtime, final IRubyObject obj, final RubyClass errorClass) {
        if (!(obj instanceof X509Extension)) {
            throw runtime.newTypeError(obj, _Extension(runtime));
        }
        final X509Extension ext = (X509Extension) obj;
        if (errorClass != null && ext.getRealObjectID() == null) {
            throw newError(runtime, errorClass, "invalid extension: missing OID");
        }
        return copy(runtime, ext);
    }

    static RubyArray copyExtensions(final Ruby runtime, final RubyArray array) {
        return copyExtensions(runtime, array, null);
    }

    static RubyArray copyExtensions(final Ruby runtime, final RubyArray array, final RubyClass errorClass) {
        final int length = array.size();
        // check element types first so TypeError takes precedence over missing OID
        for (int i = 0; i < length; i++) {
            final IRubyObject extension = array.eltInternal(i);
            if (!(extension instanceof X509Extension)) {
                throw runtime.newTypeError(extension, _Extension(runtime));
            }
        }
        final IRubyObject[] copy = new IRubyObject[length];
        for (int i = 0; i < length; i++) {
            copy[i] = copyExtension(runtime, array.eltInternal(i), errorClass);
        }
        return RubyArray.newArrayNoCopy(runtime, copy);
    }

    ASN1ObjectIdentifier getRealObjectID() {
        return objectID;
    }

    void setRealObjectID(ASN1ObjectIdentifier oid) {
        this.objectID = oid;
    }

    // this.value holds byte[], ASN1Encodable, or null (uninitialized via allocate)
    final ASN1Encodable getRealValue() throws IOException {
        if ( value instanceof ASN1Encodable ) {
            return (ASN1Encodable) value;
        }
        if ( value instanceof byte[] ) {
            return ASN1.readObject((byte[]) value);
        }
        return null;
    }

    final byte[] getRealValueEncoded() throws IOException {
        if ( value instanceof byte[] ) return (byte[]) value;
        if ( value instanceof ASN1OctetString ) {
            return ((ASN1OctetString) value).getOctets();
        }
        if ( value instanceof ASN1Encodable ) {
            return ((ASN1Encodable) value).toASN1Primitive().getEncoded(ASN1Encoding.DER);
        }
        return ByteList.NULL_ARRAY;
    }

    private static ASN1Encodable unwrapOctetString(final ASN1Encodable value) throws IOException {
        if ( value instanceof ASN1OctetString ) {
            return ASN1.readObject(((ASN1OctetString) value).getOctets());
        }
        return value;
    }

    void setRealValue(final ASN1Encodable value) {
        if ( value == null ) {
            throw new IllegalStateException("null extension value");
        }
        this.value = value;
    }

    boolean isRealCritical() { return critical; }

    void setRealCritical(boolean critical) {
        this.critical = critical;
    }

    // MRI: ossl_x509ext_initialize
    @JRubyMethod(name = "initialize", rest = true, visibility = Visibility.PRIVATE)
    public IRubyObject initialize(final ThreadContext context, final IRubyObject[] args) {
        final Ruby runtime = context.runtime;
        final int argc = Arity.checkArgumentCount(runtime, args, 1, 3);
        if ( argc == 1 ) {
            final byte[] bytes = to_der_if_possible(context, args[0]).convertToString().getBytes();
            initializeFromDER(runtime, bytes);
            return this;
        }
        set_oid(context, args[0]);
        set_value(context, args[1]);
        if ( argc > 2 ) set_critical(context, args[2]);

        return this;
    }

    // OpenSSL: d2i_X509_EXTENSION
    private void initializeFromDER(final Ruby runtime, final byte[] bytes) {
        final ASN1Primitive obj;
        try {
            obj = ASN1.readObject(bytes);
        }
        catch (IOException | IllegalArgumentException e) {
            throw newExtensionError(runtime, e);
        }
        if ( !(obj instanceof ASN1Sequence) ) {
            throw newExtensionError(runtime, "nested asn1 error");
        }
        final ASN1Sequence seq = (ASN1Sequence) obj;
        final int size = seq.size();
        if ( size < 2 ) {
            throw newExtensionError(runtime, "field missing");
        }
        if ( size > 3 ) {
            throw newExtensionError(runtime, "sequence length mismatch");
        }
        final ASN1Encodable oidObj = seq.getObjectAt(0);
        if ( !(oidObj instanceof ASN1ObjectIdentifier) ) {
            throw newExtensionError(runtime, "nested asn1 error");
        }
        final boolean crit;
        final ASN1Encodable valObj;
        if ( size == 3 ) {
            final ASN1Encodable critObj = seq.getObjectAt(1);
            if ( !(critObj instanceof ASN1Boolean) ) {
                throw newExtensionError(runtime, "nested asn1 error");
            }
            crit = ((ASN1Boolean) critObj).isTrue();
            valObj = seq.getObjectAt(2);
        }
        else {
            crit = false;
            valObj = seq.getObjectAt(1);
        }
        if ( !(valObj instanceof ASN1OctetString) ) {
            throw newExtensionError(runtime, "nested asn1 error");
        }
        setRealObjectID((ASN1ObjectIdentifier) oidObj);
        setRealCritical(crit);
        this.value = ((ASN1OctetString) valObj).getOctets();
    }

    // MRI: ossl_x509ext_initialize_copy
    @JRubyMethod(visibility = Visibility.PRIVATE)
    @Override
    public IRubyObject initialize_copy(final IRubyObject original) {
        if (this == original) return this;
        checkFrozen();
        if (!(original instanceof X509Extension)) {
            throw getRuntime().newTypeError(original, _Extension(getRuntime()));
        }

        final X509Extension that = (X509Extension) original;
        this.value = (that.value instanceof byte[]) ? ((byte[]) that.value).clone() : that.value;
        this.objectID = that.objectID;
        this.critical = that.critical;
        return this;
    }

    // MRI: ossl_x509ext_get_oid
    @JRubyMethod
    public IRubyObject oid(final ThreadContext context) {
        return context.runtime.newString( oidSym(context.runtime) );
    }

    private String oidSym(final Ruby runtime) {
        if ( objectID == null ) return "NULL";
        final String name = ASN1.oid2Sym(runtime, objectID, true);
        return name == null ? objectID.toString() : name;
    }

    // MRI: ossl_x509ext_set_oid
    @JRubyMethod(name = "oid=")
    public IRubyObject set_oid(final ThreadContext context, final IRubyObject arg) {
        final Ruby runtime = context.runtime;
        final RubyString str = arg.convertToString();
        final String oid = str.toString();
        if ( oid.indexOf('\0') >= 0 ) {
            throw runtime.newArgumentError("string contains null byte");
        }
        try {
            setRealObjectID(ASN1.getObjectID(runtime, oid));
        }
        catch (IllegalArgumentException e) {
            throw newExtensionError(runtime, "OBJ_txt2obj: " + e.getMessage());
        }
        return str;
    }

    private static final byte[] NULL = ByteList.NULL_ARRAY;

    private static final byte[] CA_ = {'C', 'A', ':'};
    private static final byte[] TRUE = {'T', 'R', 'U', 'E'};
    private static final byte[] FALSE = {'F', 'A', 'L', 'S', 'E'};
    private static final byte[] SEP = {',', ' '};
    private static final byte[] Decipher_Only = {'D', 'e', 'c', 'i', 'p', 'h', 'e', 'r', ' ', 'O', 'n', 'l', 'y'};
    private static final byte[] Digital_Signature = {'D', 'i', 'g', 'i', 't', 'a', 'l', ' ', 'S', 'i', 'g', 'n', 'a', 't', 'u', 'r', 'e'};
    private static final byte[] Non_Repudiation = {'N', 'o', 'n', ' ', 'R', 'e', 'p', 'u', 'd', 'i', 'a', 't', 'i', 'o', 'n'};
    private static final byte[] Key_Encipherment = {'K', 'e', 'y', ' ', 'E', 'n', 'c', 'i', 'p', 'h', 'e', 'r', 'm', 'e', 'n', 't'};
    private static final byte[] Data_Encipherment = {'D', 'a', 't', 'a', ' ', 'E', 'n', 'c', 'i', 'p', 'h', 'e', 'r', 'm', 'e', 'n', 't'};
    private static final byte[] Key_Agreement = {'K', 'e', 'y', ' ', 'A', 'g', 'r', 'e', 'e', 'm', 'e', 'n', 't'};
    private static final byte[] Certificate_Sign = {'C', 'e', 'r', 't', 'i', 'f', 'i', 'c', 'a', 't', 'e', ' ', 'S', 'i', 'g', 'n'};
    private static final byte[] CRL_Sign = {'C', 'R', 'L', ' ', 'S', 'i', 'g', 'n'};
    private static final byte[] Encipher_Only = {'E', 'n', 'c', 'i', 'p', 'h', 'e', 'r', ' ', 'O', 'n', 'l', 'y'};
    private static final byte[] SSL_Client = {'S', 'S', 'L', ' ', 'C', 'l', 'i', 'e', 'n', 't'};
    private static final byte[] SSL_Server = {'S', 'S', 'L', ' ', 'S', 'e', 'r', 'v', 'e', 'r'};
    private static final byte[] SSL_CA = {'S', 'S', 'L', ' ', 'C', 'A'};
    private static final byte[] SMIME = {'S', '/', 'M', 'I', 'M', 'E'};
    private static final byte[] SMIME_CA = {'S', '/', 'M', 'I', 'M', 'E', ' ', 'C', 'A'};
    private static final byte[] Object_Signing = {'O', 'b', 'j', 'e', 'c', 't', ' ', 'S', 'i', 'g', 'n', 'i', 'n', 'g'};
    private static final byte[] Object_Signing_CA = {'O', 'b', 'j', 'e', 'c', 't', ' ', 'S', 'i', 'g', 'n', 'i', 'n', 'g', ' ', 'C', 'A'};
    private static final byte[] Unused = {'U', 'n', 'u', 's', 'e', 'd'};
    private static final byte[] Unspecified = {'U', 'n', 's', 'p', 'e', 'c', 'i', 'f', 'i', 'e', 'd'};
    private static final byte[] keyid_ = {'k', 'e', 'y', 'i', 'd', ':'};

    // MRI: ossl_x509ext_get_value
    @JRubyMethod
    public RubyString value(final ThreadContext context) {
        final Ruby runtime = context.runtime;
        final byte[] enc;
        try {
            enc = getRealValueEncoded();
        }
        catch (IOException e) {
            LOG.debugStack(runtime, null, e);
            throw newExtensionError(runtime, e);
        }
        if ( objectID == null ) {
            return printableValue(runtime, enc);
        }

        final String oid = objectID.getId();
        try {
            if ( oid.equals("2.5.29.30") ) { // nameConstraints
                final ASN1Encodable asn1 = unwrapOctetString(getRealValue());
                final NameConstraints nameConstraints = NameConstraints.getInstance(asn1);
                if ( nameConstraints == null ) return printableValue(runtime, enc);
                final ByteList val = new ByteList(64);
                appendGeneralSubtrees(val, "Permitted", nameConstraints.getPermittedSubtrees());
                appendGeneralSubtrees(val, "Excluded", nameConstraints.getExcludedSubtrees());
                return runtime.newString( val );
            }

            if ( oid.equals("2.5.29.19") ) { // basicConstraints
                // cA is DEFAULT FALSE (omitted in DER)
                final ASN1Primitive obj = ASN1.readObject(enc);
                if ( !(obj instanceof ASN1Sequence) || ((ASN1Sequence) obj).size() > 2 ) {
                    return printableValue(runtime, enc);
                }
                final BasicConstraints constraints = BasicConstraints.getInstance(obj);
                final ByteList val = new ByteList(32);
                val.append(CA_);
                val.append(constraints.isCA() ? TRUE : FALSE);
                final BigInteger pathlen = constraints.getPathLenConstraint();
                if (pathlen != null) {
                    val.append(ByteList.plain(", pathlen:"));
                    val.append(ByteList.plain(pathlen.toString()));
                }
                return runtime.newString(val);
            }

            if ( oid.equals("2.5.29.15") ) { // keyUsage
                final ASN1Primitive obj = ASN1.readObject(enc);
                if ( !(obj instanceof ASN1BitString) ) return printableValue(runtime, enc);
                final byte[] bits = ((ASN1BitString) obj).getBytes();
                final byte b0 = bits.length > 0 ? bits[0] : 0;
                final byte b1 = bits.length > 1 ? bits[1] : 0;
                final ByteList val = new ByteList(64); byte[] sep = NULL;
                if ((b0 & (byte) 128) != 0) {
                    val.append(sep); val.append(Digital_Signature); sep = SEP;
                }
                if ((b0 & (byte) 64) != 0) {
                    val.append(sep); val.append(Non_Repudiation); sep = SEP;
                }
                if ((b0 & (byte) 32) != 0) {
                    val.append(sep); val.append(Key_Encipherment); sep = SEP;
                }
                if ((b0 & (byte) 16) != 0) {
                    val.append(sep); val.append(Data_Encipherment); sep = SEP;
                }
                if ((b0 & (byte) 8) != 0) {
                    val.append(sep); val.append(Key_Agreement); sep = SEP;
                }
                if ((b0 & (byte) 4) != 0) {
                    val.append(sep); val.append(Certificate_Sign); sep = SEP;
                }
                if ((b0 & (byte) 2) != 0) {
                    val.append(sep); val.append(CRL_Sign); sep = SEP;
                }
                if ((b0 & (byte) 1) != 0) {
                    val.append(sep); val.append(Encipher_Only); sep = SEP;
                }
                if ((b1 & (byte) 128) != 0) {
                    val.append(sep); val.append(Decipher_Only);
                }
                return runtime.newString(val);
            }

            if ( oid.equals("2.16.840.1.113730.1.1") ) { // nsCertType
                final ASN1Primitive obj = ASN1.readObject(enc);
                if ( !(obj instanceof ASN1BitString) ) return printableValue(runtime, enc);
                final byte[] bits = ((ASN1BitString) obj).getBytes();
                final byte b0 = bits.length > 0 ? bits[0] : 0;
                final ByteList val = new ByteList(64); byte[] sep = NULL;
                if ((b0 & (byte) 128) != 0) {
                    val.append(sep); val.append(SSL_Client); sep = SEP;
                }
                if ((b0 & (byte) 64) != 0) {
                    val.append(sep); val.append(SSL_Server); sep = SEP;
                }
                if ((b0 & (byte) 32) != 0) {
                    val.append(sep); val.append(SMIME); sep = SEP;
                }
                if ((b0 & (byte) 16) != 0) {
                    val.append(sep); val.append(Object_Signing); sep = SEP;
                }
                if ((b0 & (byte) 8) != 0) {
                    val.append(sep); val.append(Unused); sep = SEP;
                }
                if ((b0 & (byte) 4) != 0) {
                    val.append(sep); val.append(SSL_CA); sep = SEP;
                }
                if ((b0 & (byte) 2) != 0) {
                    val.append(sep); val.append(SMIME_CA); sep = SEP;
                }
                if ((b0 & (byte) 1) != 0) {
                    val.append(sep); val.append(Object_Signing_CA);
                }
                return runtime.newString(val);
            }

            if ( oid.equals("2.5.29.14") ) { // subjectKeyIdentifier
                ASN1Encodable asn1 = getRealValue();
                if ( this.value instanceof ASN1OctetString ) {
                    byte[] octets = ((ASN1OctetString) asn1).getOctets();
                    if ( octets.length > 0 && octets[0] == BERTags.OCTET_STRING ) {
                        asn1 = ASN1.readObject(octets); // read nested octets
                    }
                }
                if ( !(asn1 instanceof ASN1OctetString) ) return printableValue(runtime, enc);
                return runtime.newString( hexBytes( ((ASN1OctetString) asn1).getOctets(), 0 ) );
            }

            if ( oid.equals("2.5.29.35") ) { // authorityKeyIdentifier
                final ASN1Encodable asn1 = unwrapOctetString(getRealValue());
                if ( !(asn1 instanceof ASN1Sequence) ) return printableValue(runtime, enc);

                final ByteList val = new ByteList(72);
                final ASN1Sequence seq = (ASN1Sequence) asn1;
                final int size = seq.size();
                if ( size == 0 ) return RubyString.newEmptyString(runtime);

                for ( int i = 0; i < size; i++ ) {
                    final ASN1Encodable item = seq.getObjectAt(i);
                    if ( item instanceof ASN1TaggedObject ) {
                        ASN1Primitive obj = ASN1Shim.getTaggedObject((ASN1TaggedObject) item);
                        switch ( ((ASN1TaggedObject) item).getTagNo() ) {
                            case 0 :
                                ASN1Primitive keyid = obj.toASN1Primitive();
                                val.append(keyid_);
                                hexBytes( keyidBytes(keyid), val );
                                break;
                            case 1 :
                                GeneralName name;
                                if (obj instanceof ASN1Sequence) { // GeneralNames -> toASN1Primitive()
                                    GeneralName[] names = GeneralNames.getInstance(obj).getNames();
                                    name = names.length > 0 ? names[0] : null;
                                } else {
                                    name = GeneralName.getInstance(obj);
                                }
                                if (name != null) formatGeneralName(name, val, true);
                                break;
                            case 2 : // serial
                                val.append(new byte[] { 's','e','r','i','a','l',':' });
                                if (obj instanceof ASN1Integer) {
                                    hexBytes( ((ASN1Integer) obj).getValue().toByteArray(), val );
                                }
                                else if (obj instanceof ASN1OctetString) {
                                    hexBytes( ((ASN1OctetString) obj).getOctets(), val );
                                }
                                else {
                                    return printableValue(runtime, enc);
                                }
                                break;
                        }
                    } else if ( size == 1 ) {
                        ASN1Primitive keyid = item.toASN1Primitive();
                        hexBytes( keyidBytes(keyid), val );
                    }
                    val.append('\n');
                }
                return runtime.newString( val );
            }

            if ( oid.equals("2.5.29.21") ) { // CRLReason
                final ASN1Encodable asn1 = unwrapOctetString(getRealValue());
                if ( !(asn1 instanceof ASN1Enumerated) ) return printableValue(runtime, enc);
                final BigInteger reason = ((ASN1Enumerated) asn1).getValue();
                if ( reason.bitLength() < 32 ) {
                    switch ( reason.intValue() ) {
                        case 0:
                            return runtime.newString(new ByteList(Unspecified));
                        case 1:
                            return RubyString.newString(runtime, "Key Compromise");
                        case 2:
                            return RubyString.newString(runtime, "CA Compromise");
                        case 3:
                            return RubyString.newString(runtime, "Affiliation Changed");
                        case 4:
                            return RubyString.newString(runtime, "Superseded");
                        case 5:
                            return RubyString.newString(runtime, "Cessation Of Operation");
                        case 6:
                            return RubyString.newString(runtime, "Certificate Hold");
                        case 8:
                            return RubyString.newString(runtime, "Remove From CRL");
                        case 9:
                            return RubyString.newString(runtime, "Privilege Withdrawn");
                        case 10:
                            return RubyString.newString(runtime, "AA Compromise");
                    }
                }
                return RubyString.newString(runtime, reason.toString());
            }

            if ( oid.equals("2.5.29.17") || oid.equals("2.5.29.18") ) { // subjectAltName || issuerAltName
                ASN1Encodable asn1 = getRealValue();
                final ByteList val = new ByteList(64);
                if ( asn1 instanceof ASN1TaggedObject ) {
                    formatGeneralName(GeneralName.getInstance(asn1), val, false);
                    return runtime.newString( val );
                }
                if ( asn1 instanceof GeneralName ) {
                    formatGeneralName((GeneralName) asn1, val, false);
                    return runtime.newString( val );
                }
                asn1 = unwrapOctetString(asn1);
                if ( asn1 instanceof ASN1TaggedObject ) { // DERTaggedObject (issuerAltName wrapping)
                    formatGeneralName(GeneralName.getInstance(asn1), val, false);
                    return runtime.newString( val );
                }
                final GeneralNames generalNames = GeneralNames.getInstance(asn1);
                if ( generalNames == null ) return printableValue(runtime, enc);
                final GeneralName[] names = generalNames.getNames();
                for ( int i = 0; i < names.length; i++ ) {
                    boolean other = formatGeneralName(names[i], val, false);
                    if ( i < names.length - 1 ) {
                        if ( other ) val.append(';'); else val.append(',').append(' ');
                    }
                }
                return runtime.newString( val );
            }

            if ( oid.equals("2.5.29.37") ) { // extendedKeyUsage
                final ASN1Encodable asn1 = unwrapOctetString(getRealValue());
                if ( !(asn1 instanceof ASN1Sequence) ) return printableValue(runtime, enc);
                final ASN1Sequence seq = (ASN1Sequence) asn1;
                final ByteList val = new ByteList(64);
                final int size = seq.size();
                for ( int i = 0; i < size; i++ ) {
                    final ASN1Encodable o = seq.getObjectAt(i);
                    if ( !(o instanceof ASN1ObjectIdentifier) ) return printableValue(runtime, enc);
                    final ASN1ObjectIdentifier ekuOid = (ASN1ObjectIdentifier) o;
                    final Integer nid = ASN1.oid2nid(runtime, ekuOid);
                    String name = nid != null ? ASN1.nid2ln(runtime, nid) : null;
                    if ( name == null ) name = ekuOid.getId();
                    val.append( ByteList.plain(name) );
                    if ( i < size - 1 ) val.append(',').append(' ');
                }
                return runtime.newString( val );
            }

            if ( oid.equals("2.5.29.31") ) { // crlDistributionPoints
                final ASN1Encodable asn1 = unwrapOctetString(getRealValue());
                final CRLDistPoint distPoint = CRLDistPoint.getInstance(asn1);
                if ( distPoint == null ) return printableValue(runtime, enc);
                final ByteList val = new ByteList(64);
                final DistributionPoint[] points = distPoint.getDistributionPoints();

                for ( int i = 0; i < points.length; i++ ) {
                    if ( i > 0 ) val.append('\n').append('\n');

                    final DistributionPoint point = points[i];
                    final DistributionPointName dpName = point.getDistributionPoint();

                    if ( dpName != null && dpName.getType() == DistributionPointName.FULL_NAME ) {
                        val.append(ByteList.plain("Full Name:"));
                        val.append('\n');

                        final GeneralNames generalNames = GeneralNames.getInstance(dpName.getName());
                        final GeneralName[] names = generalNames.getNames();
                        for ( int j = 0; j < names.length; j++ ) {
                            val.append(ByteList.plain("  "));
                            formatGeneralName(names[j], val, false);
                            if ( j < names.length - 1 ) val.append('\n');
                        }
                    }
                    else if ( dpName != null && dpName.getType() == DistributionPointName.NAME_RELATIVE_TO_CRL_ISSUER ) {
                        val.append(ByteList.plain("Relative Name:"));
                        val.append('\n').append(' ').append(' ');
                        val.append(ByteList.plain(dpName.getName().toString()));
                    }
                }
                return runtime.newString( val );
            }

            if ( oid.equals("1.3.6.1.5.5.7.1.1") ) { // authorityInfoAccess
                final ASN1Encodable asn1 = unwrapOctetString(getRealValue());
                final AuthorityInformationAccess infoAccess = AuthorityInformationAccess.getInstance(asn1);
                if ( infoAccess == null ) return printableValue(runtime, enc);
                final ByteList val = new ByteList(64);
                final AccessDescription[] descriptions = infoAccess.getAccessDescriptions();

                for ( int i = 0; i < descriptions.length; i++ ) {
                    if ( i > 0 ) val.append('\n');

                    final AccessDescription description = descriptions[i];
                    val.append( ByteList.plain( accessDescriptionMethodName(runtime, description) ) );
                    val.append(' ').append('-').append(' ');
                    formatGeneralName(description.getAccessLocation(), val, false);
                }
                return runtime.newString( val );
            }

            if ( oid.equals("2.5.29.32") ) { // certificatePolicies
                final ASN1Encodable asn1 = unwrapOctetString(getRealValue());
                final ASN1Sequence policies = ASN1Sequence.getInstance(asn1);
                if ( policies == null ) return printableValue(runtime, enc);
                final ByteList val = new ByteList(64);
                for (int i = 0; i < policies.size(); i++) {
                    if (i > 0) val.append('\n');
                    final ASN1Sequence policy = ASN1Sequence.getInstance(policies.getObjectAt(i));
                    val.append(ByteList.plain("Policy: "));
                    val.append(ByteList.plain(ASN1ObjectIdentifier.getInstance(policy.getObjectAt(0)).getId()));
                    if (policy.size() < 2) continue;

                    final ASN1Sequence qualifiers = ASN1Sequence.getInstance(policy.getObjectAt(1));
                    for (int j = 0; j < qualifiers.size(); j++) {
                        final ASN1Sequence qualifier = ASN1Sequence.getInstance(qualifiers.getObjectAt(j));
                        final ASN1ObjectIdentifier qualifierId = ASN1ObjectIdentifier.getInstance(qualifier.getObjectAt(0));
                        if ("1.3.6.1.5.5.7.2.1".equals(qualifierId.getId())) {
                            val.append('\n').append(ByteList.plain("  CPS: "));
                            val.append(ByteList.plain(DERIA5String.getInstance(qualifier.getObjectAt(1)).getString()));
                        }
                    }
                }
                return runtime.newString(val);
            }

            return rawValueAsString(context, enc);
        }
        catch (IOException | IllegalArgumentException | IllegalStateException | IndexOutOfBoundsException e) {
            // matches OpenSSL X509V3_EXT_print fallback to ASN1_STRING_print
            LOG.debugStack(runtime, null, e);
            return printableValue(runtime, enc);
        }
    }

    private static IRubyObject decodeASN1Value(final ThreadContext context, final byte[] enc) throws IOException {
        final Ruby runtime = context.runtime;
        IRubyObject extValue = runtime.newString(new ByteList(enc, false));
        extValue = ASN1.decodeImpl(context, _ASN1(runtime), extValue);
        return extValue.callMethod(context, "value");
    }

    private RubyString rawValueAsString(final ThreadContext context, final byte[] enc) {
        final Ruby runtime = context.runtime;
        final IRubyObject value;
        try {
            value = decodeASN1Value(context, enc); // e.g. [ ASN1::UTF8String, ... ]
        }
        catch (IOException | IllegalArgumentException | IndexOutOfBoundsException e) {
            LOG.debugStack(runtime, "rawValueAsString", e);
            return printableValue(runtime, enc);
        }
        if ( value instanceof RubyArray ) {
            final RubyArray arr = (RubyArray) value;
            final ByteList strVal = new ByteList(64);
            final int len = arr.size();
            for ( int i = 0; i < len; i++ ) {
                IRubyObject entry = arr.eltInternal(i);
                if ( entry.respondsTo("value") ) {
                    entry = entry.callMethod(context, "value");
                }
                strVal.append( entry.asString().getByteList() );
                if ( i < len - 1 ) strVal.append(',').append(' ');
            }
            return runtime.newString(strVal);
        }
        return value.asString();
    }

    // OpenSSL ASN1_STRING_print fallback when extension decoding fails
    private static RubyString printableValue(final Ruby runtime, final byte[] bytes) {
        final ByteList out = new ByteList(bytes.length);
        for (int i = 0; i < bytes.length; i++) {
            final int b = bytes[i] & 0xff;
            out.append((b > '~' || (b < ' ' && b != '\n' && b != '\r')) ? '.' : b);
        }
        return runtime.newString(out);
    }

    private static byte[] keyidBytes(ASN1Primitive keyid) throws IOException {
        if ( keyid instanceof ASN1TaggedObject ) {
            keyid = ASN1Shim.getTaggedObject((ASN1TaggedObject) keyid);
        }
        if ( keyid instanceof ASN1OctetString ) {
            return ((ASN1OctetString) keyid).getOctets();
        }
        return keyid.getEncoded(ASN1Encoding.DER);
    }

    private static String accessDescriptionMethodName(final Ruby runtime, final AccessDescription description) {
        final ASN1ObjectIdentifier method = description.getAccessMethod();
        if ( AccessDescription.id_ad_ocsp.equals(method) ) return "OCSP";
        if ( AccessDescription.id_ad_caIssuers.equals(method) ) return "CA Issuers";

        final Integer nid = ASN1.oid2nid(runtime, method);
        if ( nid != null ) {
            final String name = ASN1.nid2ln(runtime, nid);
            if ( name != null ) return name;
        }
        return method.getId();
    }

    static final String MS_UPN_OID = "1.3.6.1.4.1.311.20.2.3"; // otherName type used by AD

    // C: "Permitted:\n  DNS:example.com\n  DNS:other.com" (and/or an "Excluded:" block)
    private static void appendGeneralSubtrees(final ByteList out, final String label,
        final GeneralSubtree[] subtrees) {
        if ( subtrees == null || subtrees.length == 0 ) return;

        if ( out.length() > 0 ) out.append('\n');
        out.append( ByteList.plain(label) );
        out.append(':');
        for ( int i = 0; i < subtrees.length; i++ ) {
            out.append('\n').append(' ').append(' ');
            final GeneralName base = subtrees[i].getBase();
            // a constrained iPAddress carries address *and* mask (8 or 32 octets)
            if ( base.getTagNo() == GeneralName.iPAddress ) {
                final byte[] ip = ((ASN1OctetString) base.getName()).getOctets();
                if ( ip.length == 8 || ip.length == 32 ) {
                    out.append('I').append('P').append(':');
                    final int half = ip.length / 2;
                    appendIPAddress(out, ip, 0, half);
                    out.append('/');
                    appendIPAddress(out, ip, half, half);
                    continue;
                }
            }
            formatGeneralName(base, out, false);
        }
    }

    private static void appendIPAddress(final ByteList out, final byte[] ip, final int off, final int len) {
        if ( len == 4 ) {
            for ( int i = 0; i < len; i++ ) {
                out.append( ConvertBytes.intToCharBytes( ((int) ip[off + i]) & 0xff ) );
                if ( i != len - 1 ) out.append('.');
            }
        }
        else {
            for ( int i = 0; i < len; i += 2 ) {
                out.append( ConvertBytes.intToHexBytes( ((ip[off+i] & 0xff) << 8 | (ip[off+i+1] & 0xff)) ) );
                if ( i != len - 2 ) out.append(':');
            }
        }
    }

    @SuppressWarnings("unchecked")
    private static boolean formatGeneralName(final GeneralName name, final ByteList out, final boolean slashed) {
        final ASN1Encodable obj = name.getName();
        String val; boolean tagged = false;
        switch ( name.getTagNo() ) {
        case GeneralName.rfc822Name:
            if ( ! tagged ) out.append('e').append('m').append('a').append('i').append('l').
                append(':');
            tagged = true;
        case GeneralName.dNSName:
            if ( ! tagged ) out.append('D').append('N').append('S').
                append(':');
            tagged = true;
        case GeneralName.uniformResourceIdentifier:
            if ( ! tagged ) out.append('U').append('R').append('I').
                append(':');
            val = DERIA5String.getInstance(obj).getString();
            out.append( ByteList.plain(val) );
            break;
        case GeneralName.directoryName:
            out.append('D').append('i').append('r').append('N').append('a').append('m').append('e').
                append(':');
            final X500Name dirName = X500Name.getInstance(obj);
            if ( slashed ) {
                final RDN[] rdns = dirName.getRDNs();
                final Hashtable defaultSymbols = getDefaultSymbols();
                for (int i = 0; i < rdns.length; i++) {
                    appendRDN(out.append('/'), rdns[i], defaultSymbols);
                }
            }
            else {
                out.append( ByteList.plain(dirName.toString()) );
            }
            break;
        case GeneralName.iPAddress:
            out.append('I').append('P').
                append(':');
            final byte[] ip = ((ASN1OctetString) name.getName()).getOctets();
            int len = ip.length; boolean ip4 = len == 4;
            if ( ip4 ) {
                for ( int i = 0; i < ip.length; i++ ) {
                    out.append( ConvertBytes.intToCharBytes( ((int) ip[i]) & 0xff ) );
                    if ( i != len - 1 ) out.append('.');
                }
            }
            else {
                for ( int i = 0; i < ip.length; i += 2 ) {
                    out.append( ConvertBytes.intToHexBytes( ((ip[i] & 0xff) << 8 | (ip[i+1] & 0xff)) ) );
                    if ( i != len - 2 ) out.append(':');
                }
            }
            break;
        case GeneralName.otherName:
            // OtherName ::= SEQUENCE { type-id OBJECT IDENTIFIER, value [0] EXPLICIT ANY }
            // C: "othername: UPN:<value>" for the MS UPN type, "othername: <oid>:<value>" otherwise
            out.append( ByteList.plain("othername: ") );
            final ASN1Sequence otherName = ASN1Sequence.getInstance(obj);
            final String typeId = ASN1ObjectIdentifier.getInstance(otherName.getObjectAt(0)).getId();
            out.append( ByteList.plain( MS_UPN_OID.equals(typeId) ? "UPN" : typeId ) );
            out.append(':');
            ASN1Encodable otherValue = otherName.getObjectAt(1);
            if ( otherValue instanceof ASN1TaggedObject ) { // [0] EXPLICIT
                otherValue = ASN1Shim.getTaggedObject((ASN1TaggedObject) otherValue);
            }
            if ( otherValue instanceof ASN1String ) {
                out.append( ByteList.plain( ((ASN1String) otherValue).getString() ) );
            }
            else {
                out.append( ByteList.plain( otherValue.toString() ) );
            }
            break; // NOTE: not a ';' separated entry (OpenSSL separates every name with ", ")
        case GeneralName.registeredID:
            out.append('R').append('I').append('D').
                append(':');
            //tagged = true;
        default:
            out.append( ByteList.plain( obj.toString() ) );
        }
        return false;
    }

    // re-invented IETFUtils.appendRDN related pieces :

    public static ByteList appendRDN(final ByteList out,
        final RDN rdn,
        final Map<ASN1ObjectIdentifier, String> oidSymbols) {

        if ( rdn.isMultiValued() ) {
            AttributeTypeAndValue[] atv = rdn.getTypesAndValues();

            boolean firstAtv = true;
            for ( int j = 0; j != atv.length; j++ ) {
                if (firstAtv) firstAtv = false;
                else out.append('+');

                appendTypeAndValue(out, atv[j], oidSymbols);
            }
            return out;
        }
        return appendTypeAndValue(out, rdn.getFirst(), oidSymbols);
    }

    private static ByteList appendTypeAndValue(final ByteList out,
        final AttributeTypeAndValue typeAndValue,
        final Map<ASN1ObjectIdentifier, String> oidSymbols) {
        ASN1ObjectIdentifier type = typeAndValue.getType();
        final String sym = oidSymbols.get(type);

        if (sym != null) {
            out.append( ByteList.plain(sym) );
        }
        else {
            out.append( ByteList.plain(type.getId()) );
        }

        out.append('=');
        valueToString(typeAndValue.getValue(), out);
        return out;
    }

    private static void valueToString(final ASN1Encodable value, final ByteList out) {
        final int size = out.getRealSize();

        if ( value instanceof ASN1String && !(value instanceof DERUniversalString) ) {
            final String str = ((ASN1String) value).getString();
            if ( str.length() > 0 && str.charAt(0) == '#' ) {
                out.append('\\');
            }
            out.append( ByteList.plain(str) );
        }
        else {
            try {
                byte[] val = value.toASN1Primitive().getEncoded(ASN1Encoding.DER);
                out.append('#').append( Hex.encode(val) );
            }
            catch (IOException e) {
                throw new IllegalArgumentException("Other value has no encoded form", e);
            }
        }

        int index = size;
        int end = out.getRealSize();

        if (end - index >= 2 && out.charAt(index) == '\\' && out.charAt(index + 1) == '#') {
            index += 2;
        }

        while ( index < end ) {
            final char c = out.charAt(index);
            if ( c == ',' || c == '"' || c == '\\' || c == '+' ||
                 c == '=' || c == '<' || c == '>'  || c == ';' ) {
                out.insert(index, '\\');
                index += 2;
                end++;
            }
            else {
                index++;
            }
        }

        int start = size;
        while ( out.getRealSize() > start && out.charAt(start) == ' ' ) {
            out.insert(start, '\\');
            start += 2;
        }

        int endBuf = out.getRealSize() - 1;
        while ( endBuf >= start && out.charAt(endBuf) == ' ' ) {
            out.insert(endBuf, '\\');
            endBuf--;
        }
    }

    private static Hashtable getDefaultSymbols() {
        try {
            Field field = BCStyle.class.getDeclaredField("DefaultSymbols");
            field.setAccessible(true);
            return (Hashtable) field.get(null);
        }
        catch (NoSuchFieldException ex) {
            LOG.debug("getDefaultSymbols", ex);
        }
        catch (SecurityException ex) {
            LOG.debug("getDefaultSymbols", ex);
        }
        catch (IllegalAccessException ex) {
            LOG.debug("getDefaultSymbols", ex);
        }
        return new Hashtable();
    }

    // MRI: ossl_x509ext_set_value
    @JRubyMethod(name = "value=")
    public IRubyObject set_value(final ThreadContext context, final IRubyObject arg) {
        final RubyString str = to_der_if_possible(context, arg).convertToString();
        this.value = str.getBytes();
        return str;
    }

    // MRI: ossl_x509ext_get_critical
    @JRubyMethod(name = "critical?")
    public IRubyObject critical_p(final ThreadContext context) {
        return context.runtime.newBoolean(isRealCritical());
    }

    // MRI: ossl_x509ext_set_critical
    @JRubyMethod(name = "critical=")
    public IRubyObject set_critical(final ThreadContext context, IRubyObject arg) {
        setRealCritical(arg.isTrue());
        return arg;
    }

    // MRI: ossl_x509ext_get_value_der
    @JRubyMethod
    public RubyString value_der(final ThreadContext context) {
        try {
            return newString(context.runtime, getRealValueEncoded());
        }
        catch (IOException e) {
            throw newExtensionError(context.runtime, e);
        }
    }

    // MRI: ossl_x509ext_to_der
    @JRubyMethod
    public RubyString to_der() {
        try {
            return newString(getRuntime(), toDER());
        }
        catch (IOException e) {
            throw newExtensionError(getRuntime(), e);
        }
    }

    final byte[] toDER() throws IOException {
        return toASN1Sequence().getEncoded(ASN1Encoding.DER);
    }

    ASN1Sequence toASN1Sequence() throws IOException {
        if ( objectID == null ) {
            throw new IOException("illegal zero content");
        }
        final ASN1EncodableVector vec = new ASN1EncodableVector();
        vec.add( objectID );
        if ( critical ) vec.add( ASN1Boolean.TRUE );
        vec.add( new DEROctetString( getRealValueEncoded() ) );
        return new DLSequence(vec);
    }

    @Override
    @JRubyMethod(name = "==")
    public IRubyObject op_equal(ThreadContext context, IRubyObject obj) {
        return equalImpl(context.runtime, obj);
    }

    private IRubyObject equalImpl(final Ruby runtime, IRubyObject obj) {
        if (this == obj) return runtime.getTrue();
        if (obj instanceof X509Extension) {
            boolean equal;
            try {
                equal = Arrays.equals(toDER(), ((X509Extension) obj).toDER());
            }
            catch (IOException e) {
                throw newExtensionError(getRuntime(), e);
            }
            return runtime.newBoolean(equal);
        }
        return runtime.getFalse();
    }

    @Override
    public IRubyObject eql_p(IRubyObject obj) {
        return equalImpl(getRuntime(), obj);
    }

    @Override
    public X509Extension clone() {
        try {
            return (X509Extension) super.clone();
        }
        catch (CloneNotSupportedException ex) {
            throw new RuntimeException(ex);
        }
    }

    static RaiseException newExtensionError(Ruby runtime, Exception e) {
        return newError(runtime, _X509(runtime).getClass("ExtensionError"), e);
    }

    static RaiseException newExtensionError(Ruby runtime, String message) {
        return newError(runtime, _X509(runtime).getClass("ExtensionError"), message);
    }

    // our custom "internal" HEX helpers :

    private static boolean isHex(final char c) {
        return ('0' <= c && c <= '9') || ('A' <= c && c <= 'F') || ('a' <= c && c <= 'f');
    }

    static boolean isHex(final String str) {
        for ( int i = 0; i < str.length(); i++ ) {
            if ( ! isHex(str.charAt(i)) ) return false;
        }
        return true;
    }

    static int upHex(final char c) {
        switch (c) {
            case '0' : return '0';
            case '1' : return '1';
            case '2' : return '2';
            case '3' : return '3';
            case '4' : return '4';
            case '5' : return '5';
            case '6' : return '6';
            case '7' : return '7';
            case '8' : return '8';
            case '9' : return '9';
            case 'A' :
            case 'a' : return 'A';
            case 'B' :
            case 'b' : return 'B';
            case 'C' :
            case 'c' : return 'C';
            case 'D' :
            case 'd' : return 'D';
            case 'E' :
            case 'e' : return 'E';
            case 'F' :
            case 'f' : return 'F';
        }
        return -1;
    }

    private static ByteList hexBytes(final byte[] data, final int off) {
        final int len = data.length - off;
        return hexBytes(data, off, len, new ByteList( len * 3 ));
    }

    private static ByteList hexBytes(final byte[] data, final ByteList out) {
        return hexBytes(data, 0, data.length, out);
    }

    //@SuppressWarnings("deprecation")
    //private static ByteList hexBytes(final ByteList data, final ByteList out) {
    //    return hexBytes(data.bytes, data.begin, data.realSize, out);
    //}

    private static ByteList hexBytes(final byte[] data, final int off, final int len, final ByteList out) {
        boolean notFist = false;
        out.ensure( len * 3 - 1 );
        for ( int i = off; i < (off + len); i++ ) {
            if ( notFist ) out.append(':');
            final byte b = data[i];
            out.append( HEX[ (b >> 4) & 0xF ] );
            out.append( HEX[ b & 0xF ] );
            notFist = true;
        }
        return out;
    }

    private static final char[] HEX = {
        '0' , '1' , '2' , '3' , '4' , '5' , '6' , '7' ,
        '8' , '9' , 'A' , 'B' , 'C' , 'D' , 'E' , 'F'
    };

}
