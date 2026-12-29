package com.eatthepath.noise.component;

public record EncapsulatedKey(byte[] sharedSecret, byte[] encapsulationMessage) {
}
