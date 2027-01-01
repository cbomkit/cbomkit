/*
 * CBOMkit CLI
 * Copyright (C) 2026 PQCA
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.pqca.scan.file;

import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;

/**
 * A temporary file the scanner wrote itself. Failing to read it is a fault of the host, not of the
 * scanned content, so the failure is unchecked and passes the handlers for corrupt archives.
 */
final class ScratchChannel implements SeekableByteChannel {
    /** Unwrapped again by the walker. */
    static final class Failure extends UncheckedIOException {
        private Failure(@Nonnull IOException cause) {
            super(cause);
        }
    }

    @Nonnull private final SeekableByteChannel channel;

    ScratchChannel(@Nonnull SeekableByteChannel channel) {
        this.channel = channel;
    }

    @Override
    public int read(@Nonnull ByteBuffer target) {
        try {
            return channel.read(target);
        } catch (IOException error) {
            throw new Failure(error);
        }
    }

    @Override
    public long position() throws IOException {
        return channel.position();
    }

    @Override
    @Nonnull
    public SeekableByteChannel position(long position) throws IOException {
        channel.position(position);
        return this;
    }

    @Override
    public long size() throws IOException {
        return channel.size();
    }

    @Override
    public int write(@Nonnull ByteBuffer source) throws IOException {
        return channel.write(source);
    }

    @Override
    @Nonnull
    public SeekableByteChannel truncate(long size) throws IOException {
        channel.truncate(size);
        return this;
    }

    @Override
    public boolean isOpen() {
        return channel.isOpen();
    }

    @Override
    public void close() throws IOException {
        channel.close();
    }
}
