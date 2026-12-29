package com.eatthepath.noise.component;

import javax.crypto.KeyAgreement;
import java.security.*;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.util.Arrays;

abstract class AbstractECKeyAgreement extends AbstractKeyAgreement {

  protected AbstractECKeyAgreement(final KeyPairGenerator keyPairGenerator) {

    final KeyAgreement keyAgreement;

    try {
      keyAgreement = KeyAgreement.getInstance("ECDH");
    } catch (final NoSuchAlgorithmException e) {
      throw new AssertionError("Every implementation of the Java platform is required to support the ECDH key agreement algorithm", e);
    }

    final KeyFactory keyFactory;

    try {
      keyFactory = KeyFactory.getInstance("EC");
    } catch (final NoSuchAlgorithmException e) {
      throw new AssertionError("Every implementation of the Java platform is required to support the EC key factory algorithm", e);
    }

    super(keyAgreement, keyPairGenerator, keyFactory);
  }

  protected abstract byte[] getPkcs8Prefix();

  @Override
  public void checkKeyPair(final KeyPair keyPair) throws InvalidKeyException {
    checkPublicKey(keyPair.getPublic());

    if (keyPair.getPrivate() instanceof ECPrivateKey ecPrivateKey) {
      final byte[] pkcs8Bytes = ecPrivateKey.getEncoded();
      final byte[] pkcs8Prefix = getPkcs8Prefix();

      if (pkcs8Bytes.length <= pkcs8Prefix.length
          || !Arrays.equals(pkcs8Prefix, 0, pkcs8Prefix.length, pkcs8Bytes, 0, pkcs8Prefix.length)) {

        throw new InvalidKeyException("Unexpected PKCS#8 prefix");
      }
    } else {
      throw new InvalidKeyException("Unexpected private key type: " + keyPair.getPrivate().getClass());
    }
  }

  @Override
  public void checkPublicKey(final PublicKey publicKey) throws InvalidKeyException {
    if (publicKey instanceof ECPublicKey ecPublicKey) {
      final byte[] x509Bytes = ecPublicKey.getEncoded();
      final byte[] x509Prefix = getX509Prefix();

      if (x509Bytes.length <= x509Prefix.length
          || !Arrays.equals(x509Prefix, 0, x509Prefix.length, x509Bytes, 0, x509Prefix.length)) {

        throw new InvalidKeyException("Unexpected X.509 prefix");
      }
    } else {
      throw new InvalidKeyException("Unexpected public key type: " + publicKey.getClass());
    }
  }
}
