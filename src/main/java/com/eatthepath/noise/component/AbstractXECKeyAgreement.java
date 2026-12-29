package com.eatthepath.noise.component;

import javax.crypto.KeyAgreement;
import java.security.*;
import java.security.interfaces.XECKey;
import java.security.spec.NamedParameterSpec;

abstract class AbstractXECKeyAgreement extends AbstractKeyAgreement {

  protected AbstractXECKeyAgreement(final KeyAgreement keyAgreement,
                          final KeyPairGenerator keyPairGenerator,
                          final KeyFactory keyFactory) {

    super(keyAgreement, keyPairGenerator, keyFactory);
  }

  @Override
  public void checkPublicKey(final PublicKey publicKey) throws InvalidKeyException {
    checkKey(publicKey);
  }

  @Override
  public void checkKeyPair(final KeyPair keyPair) throws InvalidKeyException {
    checkKey(keyPair.getPublic());
    checkKey(keyPair.getPrivate());
  }

  protected void checkKey(final Key key) throws InvalidKeyException {
    if (key instanceof XECKey xecKey) {
      if (xecKey.getParams() instanceof NamedParameterSpec namedParameterSpec) {
        if (!getKeyAgreement().getAlgorithm().equals(namedParameterSpec.getName())) {
          throw new InvalidKeyException("Unexpected key algorithm: " + namedParameterSpec.getName());
        }
      } else {
        throw new InvalidKeyException("Unexpected key parameter type: " + xecKey.getParams().getClass());
      }
    } else {
      throw new InvalidKeyException("Unexpected key type: " + key.getClass());
    }
  }
}
