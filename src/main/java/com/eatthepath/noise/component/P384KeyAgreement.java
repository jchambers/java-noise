package com.eatthepath.noise.component;

import java.security.InvalidAlgorithmParameterException;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.spec.ECGenParameterSpec;
import java.util.HexFormat;

class P384KeyAgreement extends AbstractECKeyAgreement {

  private static final byte[] X509_PREFIX = HexFormat.of().parseHex("3076301006072a8648ce3d020106052b8104002203620004");
  private static final byte[] PKCS8_PREFIX =
      HexFormat.of().parseHex("304e020100301006072a8648ce3d020106052b81040022043730350201010430");

  protected P384KeyAgreement() {
    final KeyPairGenerator keyPairGenerator;

    try {
      keyPairGenerator = KeyPairGenerator.getInstance("EC");
      keyPairGenerator.initialize(new ECGenParameterSpec("secp384r1"));
    } catch (final NoSuchAlgorithmException e) {
      throw new AssertionError("Every implementation of the Java platform is required to support the EC key pair generation algoritm", e);
    } catch (final InvalidAlgorithmParameterException e) {
      throw new AssertionError("Every implementation of the Java platform is required to support the secp384r1 curve", e);
    }

    super(keyPairGenerator);
  }

  @Override
  public String getName() {
    return "P384";
  }

  @Override
  public int getPublicKeyLength() {
    return 48;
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
