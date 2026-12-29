package com.eatthepath.noise.component;

import java.security.InvalidAlgorithmParameterException;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.spec.ECGenParameterSpec;
import java.util.HexFormat;

class P521KeyAgreement extends AbstractECKeyAgreement {

  private static final byte[] X509_PREFIX = HexFormat.of().parseHex("30819b301006072a8648ce3d020106052b810400230381860004");
  private static final byte[] PKCS8_PREFIX =
      HexFormat.of().parseHex("3060020100301006072a8648ce3d020106052b81040023044930470201010442");

  protected P521KeyAgreement() throws NoSuchAlgorithmException {
    final KeyPairGenerator keyPairGenerator;

    try {
      keyPairGenerator = KeyPairGenerator.getInstance("EC");
    } catch (final NoSuchAlgorithmException e) {
      throw new AssertionError("Every implementation of the Java platform is required to support the EC key pair generation algoritm", e);
    }

    try {
      keyPairGenerator.initialize(new ECGenParameterSpec("secp521r1"));
    } catch (final InvalidAlgorithmParameterException e) {
      throw new NoSuchAlgorithmException("secp521r1 not supported", e);
    }

    super(keyPairGenerator);
  }

  @Override
  public String getName() {
    return "P521";
  }

  @Override
  public int getPublicKeyLength() {
    return 66;
  }

  @Override
  protected byte[] getX509Prefix() {
    return X509_PREFIX;
  }

  @Override
  protected byte[] getPkcs8Prefix() {
    return PKCS8_PREFIX;
  }
}
