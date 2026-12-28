require File.expand_path('../test_helper', File.dirname(__FILE__))

class TestX509Request < TestCase
  def setup!
    @rsa1024 = Fixtures.pkey('rsa1024')
    @rsa2048 = Fixtures.pkey('rsa2048')
    @dsa256  = Fixtures.pkey('dsa256')
    @dsa512  = Fixtures.pkey('dsa512')
    @dn = OpenSSL::X509::Name.parse('/DC=org/DC=ruby-lang/CN=GOTOU Yuuzou')
  end
  private :setup!

  def test_public_key
    setup!
    req = issue_csr(0, @dn, @rsa2048, OpenSSL::Digest.new('SHA256'))
    assert_equal(@rsa2048.public_key.to_der, req.public_key.to_der)
    req = OpenSSL::X509::Request.new(req.to_der)
    assert_equal(@rsa2048.public_key.to_der, req.public_key.to_der)

    return if fips?

    req = issue_csr(0, @dn, @dsa512, OpenSSL::Digest.new('SHA256'))
    assert_equal(@dsa512.public_key.to_der, req.public_key.to_der)
    req = OpenSSL::X509::Request.new(req.to_der)
    assert_equal(@dsa512.public_key.to_der, req.public_key.to_der)
  end

  def test_sign_and_verify_rsa_sha256
    setup!
    req = issue_csr(0, @dn, @rsa2048, OpenSSL::Digest.new('SHA256'))
    assert_equal(true,  req.verify(@rsa2048))
    assert_equal(false, req.verify(@rsa1024)) unless fips?
    assert_equal(false, request_error_returns_false { req.verify(@dsa256) })
    assert_equal(false, request_error_returns_false { req.verify(@dsa512) })
    req.subject = OpenSSL::X509::Name.parse('/C=JP/CN=FooBar')
    assert_equal(false, req.verify(@rsa2048))
  end

  def test_sign_and_verify_rsa_sha1
    omit_on_fips 'RSA-1024 and SHA-1 not FIPS approved'

    setup!
    req = issue_csr(0, @dn, @rsa1024, OpenSSL::Digest.new('SHA1'))
    assert_equal(true,  req.verify(@rsa1024))
    assert_equal(false, req.verify(@rsa2048))
    assert_equal(false, request_error_returns_false { req.verify(@dsa256) })
    assert_equal(false, request_error_returns_false { req.verify(@dsa512) })
    # req.version = 1
    # assert_equal(false, req.verify(@rsa1024))
  #rescue OpenSSL::X509::RequestError # RHEL 9 disables SHA1
  end

  def test_sign_and_verify_rsa_md5
    omit_on_fips 'MD5 digest is not FIPS-approved'

    setup!
    req = issue_csr(0, @dn, @rsa2048, OpenSSL::Digest.new('MD5'))
    assert_equal(false, req.verify(@rsa1024))
    assert_equal(true, req.verify(@rsa2048))
    assert_equal(false, request_error_returns_false { req.verify(@dsa256) })
    assert_equal(false, request_error_returns_false { req.verify(@dsa512) })
    req.subject = OpenSSL::X509::Name.parse('/C=JP/CN=FooBar')
    assert_equal(false, req.verify(@rsa2048))
  # rescue OpenSSL::X509::RequestError # RHEL7 disables MD5
  end

  def test_sign_and_verify_dsa
    omit_on_fips 'DSA is not approved for signature generation'

    setup!
    req = issue_csr(0, @dn, @dsa512, OpenSSL::Digest.new('SHA256'))
    assert_equal(false, request_error_returns_false { req.verify(@rsa1024) })
    assert_equal(false, request_error_returns_false { req.verify(@rsa2048) })
    assert_equal(false, req.verify(@dsa256))
    assert_equal(true,  req.verify(@dsa512))
    req.public_key = @rsa1024.public_key
    assert_equal(false, req.verify(@dsa512))
  end

  def test_csr_request_extensions
    key = OpenSSL::PKey::RSA.new(2048)
    csr = OpenSSL::X509::Request.new

    csr.version = 0
    csr.subject = OpenSSL::X509::Name.new [['CN', 'example.com']]
    csr.public_key = key.public_key

    names = OpenSSL::X509::ExtensionFactory.new
                                           .create_extension('subjectAltName', 'DNS:example.com', false)

    ext_req = OpenSSL::ASN1::Set [OpenSSL::ASN1::Sequence([names])]
    csr.add_attribute OpenSSL::X509::Attribute.new('extReq', ext_req)

    csr.sign(key, OpenSSL::Digest.new('SHA256'))

    assert_equal 'sha256WithRSAEncryption', csr.signature_algorithm

    # The combination of the extreq and the stringification / revivification
    # is what triggers the bad behaviour in the extension. (Any extended
    # request type should do, but this matches my observed problems)
    csr = OpenSSL::X509::Request.new(csr.to_s)

    assert_equal '/CN=example.com', csr.subject.to_s

    assert_equal 0, csr.version
  end

  def test_csr_request_ec_key
    key = OpenSSL::PKey::EC.generate('secp384r1')

    csr = OpenSSL::X509::Request.new
    csr.public_key = key
    csr.subject = OpenSSL::X509::Name.new([['CN', 'foo.bar.cat', OpenSSL::ASN1::UTF8STRING]])
    csr.version = 2

    assert_equal 'NULL', csr.signature_algorithm

    csr.sign key, OpenSSL::Digest.new('SHA256') # does not raise

    assert_equal 'ecdsa-with-SHA256', csr.signature_algorithm

    assert_true csr.verify(key)
  end

  def test_version
    csr = OpenSSL::X509::Request.new
    assert_equal(-1, csr.version)

    req = OpenSSL::X509::Request.new
    req.version = 1
    assert_equal 1, req.version
  end

  def create_ext_req(exts)
    ef = OpenSSL::X509::ExtensionFactory.new
    exts = exts.collect { |e| ef.create_extension(*e) }
    OpenSSL::ASN1::Set([OpenSSL::ASN1::Sequence(exts)])
  end

  def get_ext_req(ext_req_value)
    set = OpenSSL::ASN1.decode(ext_req_value)
    seq = set.value[0]
    seq.value.collect { |asn1ext| OpenSSL::X509::Extension.new(asn1ext).to_a }
  end

  def test_attr
    setup!
    exts = [
      ['keyUsage', 'Digital Signature, Key Encipherment', true],
      ['subjectAltName', 'email:gotoyuzo@ruby-lang.org', false]
    ]
    attrval = create_ext_req(exts)
    attrs = [
      OpenSSL::X509::Attribute.new('extReq', attrval),
      OpenSSL::X509::Attribute.new('msExtReq', attrval)
    ]

    req0 = issue_csr(0, @dn, @rsa2048, OpenSSL::Digest.new('SHA256'))
    attrs.each { |attr| req0.add_attribute(attr) }
    req1 = issue_csr(0, @dn, @rsa2048, OpenSSL::Digest.new('SHA256'))
    req1.attributes = attrs
    assert_equal req0.to_der, req1.to_der

    attrs = req0.attributes
    assert_equal 2, attrs.size
    assert_equal 'extReq', attrs[0].oid
    assert_equal 'msExtReq', attrs[1].oid
    assert_equal exts, get_ext_req(attrs[0].value)
    assert_equal exts, get_ext_req(attrs[1].value)

    req = OpenSSL::X509::Request.new(req0.to_der)
    attrs = req.attributes
    assert_equal 2, attrs.size
    assert_equal 'extReq', attrs[0].oid
    assert_equal 'msExtReq', attrs[1].oid
    assert_equal exts, get_ext_req(attrs[0].value)
    assert_equal exts, get_ext_req(attrs[1].value)
  end

  def test_dup
    setup!
    req = issue_csr(0, @dn, @rsa2048, OpenSSL::Digest.new('SHA256'))
    assert_equal req.to_der, req.dup.to_der
  end

  # from GH-150
  def test_to_der_new_from_der
    omit_on_fips 'RSA-1024 and SHA-1 not FIPS approved'

    require 'base64'
    # Build the CSR
    key = OpenSSL::PKey::RSA.new TEST_KEY_RSA1024
    request = OpenSSL::X509::Request.new
    request.subject = OpenSSL::X509::Name.new([['CN', 'common_name', OpenSSL::ASN1::UTF8STRING]])
    request.public_key = key.public_key
    request.sign(key, OpenSSL::Digest.new('SHA1'))
    # One request is decoded from a `encode64` the other one is from `strict_encode64`
    decoded = Base64.decode64(Base64.encode64(request.to_der))
    strictly_decoded = Base64.decode64(Base64.strict_encode64(request.to_der))

    # # Both strings are decoded identically
    # decoded == strictly_decoded #=> true
    # # .. even on byte level
    # decoded.split(//) == strictly_decoded.split(//) #= true

    OpenSSL::X509::Request.new(strictly_decoded) #=> #<OpenSSL::X509::Request:0x4f290f46>
    OpenSSL::X509::Request.new(decoded) #=> OpenSSL::X509::RequestError: invalid certificate request data
  end

  def test_to_text
    setup!
    req = issue_csr(0, @dn, @rsa2048, OpenSSL::Digest.new('SHA256'))
    text = req.to_text

    assert_not_nil text
    assert_match(/\ACertificate Request:\n/, text)
    assert_match(/Version: 1 \(0x0\)/, text)
    assert_match(/Subject: /, text)
    assert_match(/GOTOU Yuuzou/, text)
    assert_match(/Subject Public Key Info:/, text)
    assert_match(/Public Key Algorithm: /, text)
    assert_match(/Signature Algorithm: /, text)
    assert_match(/[0-9a-f]{2}(:[0-9a-f]{2})+/, text)
  end

  def test_to_text_with_attributes
    setup!
    req = OpenSSL::X509::Request.new
    req.version = 0
    req.subject = @dn
    req.public_key = @rsa2048.public_key

    exts = [
      OpenSSL::X509::ExtensionFactory.new.create_extension('subjectAltName',
                                                           'DNS:example.com')
    ]
    ext_req = OpenSSL::ASN1::Set([OpenSSL::ASN1::Sequence(exts.map(&:to_der).map do |d|
      OpenSSL::ASN1.decode(d)
    end)])
    req.add_attribute(OpenSSL::X509::Attribute.new('extReq', ext_req))
    req.sign(@rsa2048, OpenSSL::Digest.new('SHA256'))

    text = req.to_text
    assert_match(/Certificate Request:/, text)
    assert_match(/Attributes:/, text)
  end

  def test_to_text_empty_request
    req = OpenSSL::X509::Request.new
    text = req.to_text
    assert_match(/Certificate Request:/, text)
    assert_match(/Attributes:/, text)
    assert_match(/\(none\)/, text)
  end

  def test_initialize_input_validation
    setup!
    assert_raise(TypeError) { OpenSSL::X509::Request.new(1) }
    assert_raise(TypeError) { OpenSSL::X509::Request.new(nil) }
    assert_raise(ArgumentError) { OpenSSL::X509::Request.new(1, 2) }
    assert_raise(OpenSSL::X509::RequestError) { OpenSSL::X509::Request.new('') }
    assert_raise(OpenSSL::X509::RequestError) { OpenSSL::X509::Request.new('not a csr') }

    req = issue_csr(0, @dn, @rsa2048, 'SHA256')
    attr = OpenSSL::X509::Attribute.new('extReq', OpenSSL::ASN1::Set([]))
    req.add_attribute(attr)
    req.sign(@rsa2048, 'SHA256')

    to_str_obj = Object.new
    der = req.to_der
    to_str_obj.define_singleton_method(:to_str) { der }
    assert_equal der, OpenSSL::X509::Request.new(to_str_obj).to_der

    to_der_obj = Object.new
    to_der_obj.define_singleton_method(:to_der) { der }
    assert_equal der, OpenSSL::X509::Request.new(to_der_obj).to_der

    bad_der_obj = Object.new
    bad_der_obj.define_singleton_method(:to_der) { 1 }
    assert_raise(TypeError) { OpenSSL::X509::Request.new(bad_der_obj) }

    # failed re-initialize preserves existing state
    assert_raise(OpenSSL::X509::RequestError) { req.send(:initialize, 'garbage') }
    assert_equal @dn, req.subject
    assert_equal 1, req.attributes.size
    assert_equal true, req.verify(@rsa2048)

    # successful re-initialize replaces attributes instead of appending
    req.send(:initialize, der)
    assert_equal 1, req.attributes.size

    frozen = OpenSSL::X509::Request.new.freeze
    assert_raise(FrozenError) { frozen.send(:initialize) }
    assert_raise(FrozenError) { frozen.send(:initialize, der) }
  end

  def test_initialize_copy_validation
    setup!
    req = issue_csr(0, @dn, @rsa2048, 'SHA256')
    assert_raise(TypeError) { req.send(:initialize_copy, 1) }
    assert_raise(TypeError) { req.send(:initialize_copy, nil) }

    frozen = OpenSSL::X509::Request.new.freeze
    assert_raise(FrozenError) { frozen.send(:initialize_copy, frozen) }
    assert_raise(FrozenError) { frozen.send(:initialize_copy, req) }

    copy = req.dup
    assert_equal true, copy.verify(@rsa2048)
    copy.subject = OpenSSL::X509::Name.parse('/CN=changed')
    assert_equal false, copy.verify(@rsa2048)
    assert_equal true, req.verify(@rsa2048)
    assert_equal @dn, req.subject

    ed = OpenSSL::PKey.generate_key('ED25519')
    ed_req = OpenSSL::X509::Request.new
    ed_req.version = 0
    ed_req.subject = @dn
    ed_req.public_key = ed
    ed_req.sign(ed, nil)
    ed_copy = ed_req.dup
    assert_equal true, ed_copy.verify(ed)
    assert_equal ed_req.to_der, ed_copy.to_der

    if defined?(JRUBY_VERSION)
      empty = OpenSSL::X509::Request.new
      empty_copy = empty.dup
      empty_copy.subject = @dn
      assert_equal '', empty.subject.to_s
    end
  end

  def test_accessor_validation
    setup!
    [OpenSSL::X509::Request.new, OpenSSL::X509::Request.allocate].each do |req|
      assert_equal(-1, req.version)
      assert_kind_of OpenSSL::X509::Name, req.subject
      assert_equal '', req.subject.to_s
      assert_equal [], req.attributes
      assert_equal 'NULL', req.signature_algorithm
      assert_raise(OpenSSL::X509::RequestError) { req.public_key }
      assert_raise(OpenSSL::X509::RequestError) { req.to_der }
      assert_raise(OpenSSL::X509::RequestError) { req.to_pem }
      assert_raise(OpenSSL::X509::RequestError) { req.to_s }
      assert_match(/Certificate Request:/, req.to_text)
    end

    req = OpenSSL::X509::Request.new
    assert_equal 0, req.send(:version=, 0)
    assert_equal 0, req.version
    assert_equal 0.5, req.send(:version=, 0.5)
    assert_equal 0, req.version
    assert_raise(OpenSSL::X509::RequestError) { req.version = -1 }
    assert_raise(TypeError) { req.version = '0' }
    assert_raise(TypeError) { req.version = nil }
    assert_raise(RangeError) { req.version = 2**100 }

    assert_raise(TypeError) { req.subject = 1 }
    assert_raise(TypeError) { req.subject = nil }
    assert_raise(TypeError) { req.subject = '/CN=bad' }

    name = OpenSSL::X509::Name.parse('/CN=orig')
    req.subject = name
    name.add_entry('O', 'mutated')
    assert_equal '/CN=orig', req.subject.to_s
    req.subject.add_entry('OU', 'also-mutated')
    assert_equal '/CN=orig', req.subject.to_s

    assert_raise(TypeError) { req.public_key = 1 }
    assert_raise(TypeError) { req.public_key = nil }
    assert_raise(TypeError) { req.public_key = 'key' }
    assert_raise(TypeError) { req.public_key = OpenSSL::PKey::EC.generate('prime256v1').public_key }
    assert_raise(OpenSSL::X509::RequestError) { req.public_key = OpenSSL::PKey::RSA.new }

    req.public_key = @rsa2048
    assert_equal false, req.public_key.private? if defined?(JRUBY_VERSION)
    assert_no_match(/privateExponent|Private-Key/i, req.to_text)
  end

  def test_attributes_validation
    req = OpenSSL::X509::Request.new
    attr = OpenSSL::X509::Attribute.new('extReq', OpenSSL::ASN1::Set([]))
    req.add_attribute(attr)

    assert_raise(TypeError) { req.attributes = 1 }
    assert_raise(TypeError) { req.attributes = nil }
    assert_raise(TypeError) { req.attributes = [1] }
    assert_raise(TypeError) { req.attributes = [attr, 1] }
    assert_raise(TypeError) { req.attributes = [OpenSSL::X509::Attribute.allocate, 1] }
    assert_equal 1, req.attributes.size

    assert_raise(TypeError) { req.add_attribute(1) }
    assert_raise(TypeError) { req.add_attribute(nil) }
    assert_raise(OpenSSL::X509::RequestError) { req.add_attribute(OpenSSL::X509::Attribute.allocate) }
    assert_equal 1, req.attributes.size

    # copy isolation on setter and getter
    attr.oid = 'msExtReq'
    assert_equal 'extReq', req.attributes.first.oid
    req.attributes.first.oid = 'msExtReq'
    assert_equal 'extReq', req.attributes.first.oid

    assert_raise(OpenSSL::X509::RequestError) { req.attributes = [OpenSSL::X509::Attribute.allocate] }
    assert_equal 1, req.attributes.size if defined?(JRUBY_VERSION)
  end

  def test_sign_and_verify_validation
    setup!
    req = OpenSSL::X509::Request.new
    req.version = 0
    req.subject = @dn
    req.public_key = @rsa2048.public_key

    assert_raise(TypeError) { req.sign(1, 'SHA256') }
    assert_raise(TypeError) { req.sign(nil, 'SHA256') }
    assert_raise(ArgumentError) { req.sign(@rsa2048.public_key, 'SHA256') }
    assert_raise(TypeError) { req.sign(@rsa2048, 1) }
    assert_raise(TypeError) { req.sign(@rsa2048, :SHA256) }

    assert_raise(OpenSSL::X509::RequestError) { OpenSSL::X509::Request.new.sign(@rsa2048, 'SHA256') }
    assert_raise(OpenSSL::X509::RequestError) { OpenSSL::X509::Request.new.verify(@rsa2048) }
    assert_raise(OpenSSL::X509::RequestError) { req.verify(@rsa2048) }

    # signing with public_key only (no subject) succeeds
    pubkey_only = OpenSSL::X509::Request.new
    pubkey_only.version = 0
    pubkey_only.public_key = @rsa2048.public_key
    pubkey_only.sign(@rsa2048, 'SHA256')
    assert_equal true, pubkey_only.verify(@rsa2048)

    req.sign(@rsa2048, 'SHA256')
    assert_equal true, req.verify(@rsa2048)
    assert_equal false, req.verify(OpenSSL::PKey::RSA.new)

    assert_raise(TypeError) { req.verify(1) }
    assert_raise(TypeError) { req.verify(nil) }
    assert_raise(TypeError) { req.verify(OpenSSL::PKey::EC.generate('prime256v1').public_key) }

    # failed re-sign preserves existing signed state
    assert_raise(ArgumentError) { req.sign(@rsa2048.public_key, 'SHA256') }
    assert_equal true, req.verify(@rsa2048)
  end

  private

  def issue_csr(ver, dn, key, digest)
    req = OpenSSL::X509::Request.new
    req.version = ver
    req.subject = dn
    req.public_key = key.public_key
    req.sign(key, digest)
    req
  end

  def request_error_returns_false
    yield
  rescue OpenSSL::X509::RequestError
    false
  end

  TEST_KEY_RSA1024 = <<~_END_OF_PEM_
    -----BEGIN RSA PRIVATE KEY-----
    MIICXgIBAAKBgQDLwsSw1ECnPtT+PkOgHhcGA71nwC2/nL85VBGnRqDxOqjVh7Cx
    aKPERYHsk4BPCkE3brtThPWc9kjHEQQ7uf9Y1rbCz0layNqHyywQEVLFmp1cpIt/
    Q3geLv8ZD9pihowKJDyMDiN6ArYUmZczvW4976MU3+l54E6lF/JfFEU5hwIDAQAB
    AoGBAKSl/MQarye1yOysqX6P8fDFQt68VvtXkNmlSiKOGuzyho0M+UVSFcs6k1L0
    maDE25AMZUiGzuWHyaU55d7RXDgeskDMakD1v6ZejYtxJkSXbETOTLDwUWTn618T
    gnb17tU1jktUtU67xK/08i/XodlgnQhs6VoHTuCh3Hu77O6RAkEA7+gxqBuZR572
    74/akiW/SuXm0SXPEviyO1MuSRwtI87B02D0qgV8D1UHRm4AhMnJ8MCs1809kMQE
    JiQUCrp9mQJBANlt2ngBO14us6NnhuAseFDTBzCHXwUUu1YKHpMMmxpnGqaldGgX
    sOZB3lgJsT9VlGf3YGYdkLTNVbogQKlKpB8CQQDiSwkb4vyQfDe8/NpU5Not0fII
    8jsDUCb+opWUTMmfbxWRR3FBNu8wnym/m19N4fFj8LqYzHX4KY0oVPu6qvJxAkEA
    wa5snNekFcqONLIE4G5cosrIrb74sqL8GbGb+KuTAprzj5z1K8Bm0UW9lTjVDjDi
    qRYgZfZSL+x1P/54+xTFSwJAY1FxA/N3QPCXCjPh5YqFxAMQs2VVYTfg+t0MEcJD
    dPMQD5JX6g5HKnHFg2mZtoXQrWmJSn7p8GJK8yNTopEErA==
    -----END RSA PRIVATE KEY-----
  _END_OF_PEM_
end
