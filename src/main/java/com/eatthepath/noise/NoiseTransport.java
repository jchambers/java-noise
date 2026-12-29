package com.eatthepath.noise;

/// A Noise transport is an interactive reader and writer of Noise transport messages. In the terminology of the Noise
/// Protocol Framework specification, a `NoiseTransport` instance encapsulates the two "cipher states" produced by
/// "splitting" a [NoiseHandshake].
///
/// Noise transport instances are stateful and are _not_ thread-safe.
///
/// @see NoiseHandshake#toTransport()
public interface NoiseTransport extends NoiseTransportReader, NoiseTransportWriter {
}
