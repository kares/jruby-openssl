# coding: US-ASCII
require File.expand_path('../test_helper', File.dirname(__FILE__))

class TestX509Revoked < TestCase

  def setup; require 'openssl' end

  def test_new
    rev = OpenSSL::X509::Revoked.new
    assert_equal 0, rev.serial
    assert_equal nil, rev.time
    assert_equal [], rev.extensions
    assert_raises(TypeError) { rev.time = nil }
    assert_raises(TypeError) { rev.serial = nil }
    assert_raises(TypeError) { rev.serial = '1' }
    rev.time = 1.5
    assert_equal 1, rev.time.to_i
    assert_raises(ArgumentError) { rev.time = 'x' }

    rev.time = Time.new(2024, 3, 5, 12, 34, 56.789, '+05:30')
    assert_equal 1_709_622_296, rev.time.to_i
    assert rev.time.utc?
    assert_equal 0, rev.time.nsec

    assert_raises(TypeError) { rev.extensions = nil }
    assert_raises(TypeError) { rev.add_extension(nil) }
    if RUBY_VERSION >= '2.0.0' || defined? JRUBY_VERSION
      assert rev.inspect.index('#<OpenSSL::X509::Revoked:') == 0
    end
  end

  def test_serial=
    rev = OpenSSL::X509::Revoked.new
    rev.serial = OpenSSL::BN.new '1234567890'
    assert_equal '1234567890', rev.serial.to_s
    rev.serial = 4242
    assert_equal '4242', rev.serial.to_s
  end

  def test_assigned_extensions_are_owned_by_revoked
    rev = OpenSSL::X509::Revoked.new
    extension = OpenSSL::X509::Extension.new('CRLReason', 'keyCompromise')
    extensions = [extension]
    rev.extensions = extensions

    extensions.clear
    extension.oid = 'keyUsage'
    assert_equal 1, rev.extensions.size
    assert_equal 'CRLReason', rev.extensions.first.oid

    rev.extensions.clear
    assert_equal 1, rev.extensions.size

    assert_raises(TypeError) { rev.extensions = [Object.new] }
    assert_equal 1, rev.extensions.size

    rev = OpenSSL::X509::Revoked.new
    extension.oid = 'CRLReason'

    rev.add_extension(extension)

    extension.oid = 'keyUsage'
    assert_equal 'CRLReason', rev.extensions.first.oid
  end

  def test_to_der
    rev = OpenSSL::X509::Revoked.new
    rev.serial = 42
    rev.time = Time.at(1)

    entries = OpenSSL::ASN1.decode(rev.to_der).value
    assert_equal 42, entries[0].value.to_i
    assert_equal Time.at(1).utc, entries[1].value

    other = OpenSSL::X509::Revoked.new
    other.serial = 42
    other.time = Time.at(1)
    assert_equal rev, other
  end

  def test_initialize_and_allocate_safety
    assert_instance_of OpenSSL::X509::Revoked, OpenSSL::X509::Revoked.new(1, 2)
    rev = OpenSSL::X509::Revoked.new
    rev.serial = 5
    rev.freeze
    assert_same rev, rev.send(:initialize)
    assert_equal 5, rev.serial.to_i

    alloc = OpenSSL::X509::Revoked.allocate
    assert_equal 0, alloc.serial.to_i
    assert_nil alloc.time
    assert_equal [], alloc.extensions
    assert_match(/\A#<OpenSSL::X509::Revoked:/, alloc.inspect)
  end

  def test_initialize_copy
    rev = OpenSSL::X509::Revoked.new
    assert_raises(OpenSSL::X509::RevokedError) { rev.dup }

    rev.serial = 99
    rev.time = Time.utc(2025, 1, 1)
    rev.add_extension(OpenSSL::X509::Extension.new('CRLReason', OpenSSL::ASN1::Enumerated.new(1).to_der))

    duped = rev.dup
    assert_equal rev, duped

    duped.serial = 100
    duped.time = Time.utc(2025, 1, 2)
    duped.add_extension(OpenSSL::X509::Extension.new('CRLReason', OpenSSL::ASN1::Enumerated.new(2).to_der))

    assert_equal 99, rev.serial.to_i
    assert_equal Time.utc(2025, 1, 1), rev.time
    assert_equal 1, rev.extensions.size

    assert_raises(TypeError) { rev.send(:initialize_copy, 1) }
    assert_raises(FrozenError) { rev.freeze.send(:initialize_copy, rev) }
  end

  def test_serial_and_time_return_values_and_isolation
    rev = OpenSSL::X509::Revoked.new
    bn = OpenSSL::BN.new('42')
    assert_same bn, rev.send(:serial=, bn)
    bn.set_bit!(10)
    assert_equal 42, rev.serial.to_i

    rev.serial.set_bit!(10)
    assert_equal 42, rev.serial.to_i

    assert_equal 10, rev.send(:serial=, 10)
    assert_raises(TypeError) { rev.serial = 1.5 }

    assert_equal 100, rev.send(:time=, 100)
    assert_raises(TypeError) { rev.time = Object.new }
  end

  def test_extensions_validation
    rev = OpenSSL::X509::Revoked.new
    rev.add_extension(OpenSSL::X509::Extension.new('CRLReason', OpenSSL::ASN1::Enumerated.new(1).to_der))
    rev.extensions.first.oid = 'keyUsage'
    assert_equal 'CRLReason', rev.extensions.first.oid

    assert_raises(TypeError) { rev.add_extension(1) }
    assert_raises(OpenSSL::X509::RevokedError) { rev.add_extension(OpenSSL::X509::Extension.allocate) }
    assert_raises(TypeError) { rev.extensions = [OpenSSL::X509::Extension.allocate, Object.new] }
    assert_raises(OpenSSL::X509::RevokedError) { rev.extensions = [OpenSSL::X509::Extension.allocate] }
  end

end
