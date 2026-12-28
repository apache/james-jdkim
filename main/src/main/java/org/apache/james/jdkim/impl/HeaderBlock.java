/****************************************************************
 * Licensed to the Apache Software Foundation (ASF) under one   *
 * or more contributor license agreements.  See the NOTICE file *
 * distributed with this work for additional information        *
 * regarding copyright ownership.  The ASF licenses this file   *
 * to you under the Apache License, Version 2.0 (the            *
 * "License"); you may not use this file except in compliance   *
 * with the License.  You may obtain a copy of the License at   *
 *                                                              *
 *   http://www.apache.org/licenses/LICENSE-2.0                 *
 *                                                              *
 * Unless required by applicable law or agreed to in writing,   *
 * software distributed under the License is distributed on an  *
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY       *
 * KIND, either express or implied.  See the License for the    *
 * specific language governing permissions and limitations      *
 * under the License.                                           *
 ****************************************************************/
package org.apache.james.jdkim.impl;

import org.apache.james.mime4j.MimeException;
import org.apache.james.mime4j.io.MaxHeaderLengthLimitException;

import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;

/**
 * The header block of a message, up to the empty line that ends it, read from a stream whose remaining octets
 * are the body. Expects CRLF line ends.
 */
class HeaderBlock {

    private static final byte[] TERMINATOR = {'\r', '\n', '\r', '\n'};
    private static final int INITIAL_CAPACITY = 4096;

    private final byte[] buffer;
    private final int length;
    private final InputStream body;

    private HeaderBlock(byte[] buffer, int length, int read, InputStream in) {
        this.buffer = buffer;
        this.length = length;
        this.body = new BodyInputStream(buffer, length, read, in);
    }

    /**
     * @param in        the message
     * @param maxLength the length over which the header block is refused
     * @throws MimeException if the header block is longer
     */
    static HeaderBlock read(InputStream in, long maxLength) throws IOException, MimeException {
        byte[] buffer = new byte[INITIAL_CAPACITY];
        int read = 0;
        // the number of octets of the terminator seen so far: the header block starts right after a (virtual) CRLF
        int matched = 2;
        int length = 0;
        while (matched < TERMINATOR.length) {
            if (length == read) {
                if (read == buffer.length) {
                    buffer = Arrays.copyOf(buffer, 2 * buffer.length);
                }
                int count = in.read(buffer, read, buffer.length - read);
                if (count == -1) {
                    break;
                }
                read += count;
                continue;
            }
            byte b = buffer[length++];
            if (b == TERMINATOR[matched]) {
                matched++;
            } else {
                matched = b == '\r' ? 1 : 0;
            }
            if (length > maxLength) {
                throw new MaxHeaderLengthLimitException("Maximum total header length limit (" + maxLength + ") exceeded");
            }
        }
        return new HeaderBlock(buffer, length, read, in);
    }

    /**
     * @return the array whose first {@link #length()} octets are the header block, the empty line included
     */
    byte[] buffer() {
        return buffer;
    }

    int length() {
        return length;
    }

    /**
     * @return what follows the header block, to be read once. Closing it does not close the message stream.
     */
    InputStream body() {
        return body;
    }

    /**
     * The octets read past the header block, then the rest of the message.
     */
    private static class BodyInputStream extends InputStream {
        private final byte[] ahead;
        private int position;
        private final int limit;
        private final InputStream in;

        private BodyInputStream(byte[] ahead, int position, int limit, InputStream in) {
            this.ahead = ahead;
            this.position = position;
            this.limit = limit;
            this.in = in;
        }

        @Override
        public int read() throws IOException {
            return position < limit ? ahead[position++] & 0xFF : in.read();
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            if (position == limit || len == 0) {
                return in.read(b, off, len);
            }
            int count = Math.min(len, limit - position);
            System.arraycopy(ahead, position, b, off, count);
            position += count;
            return count;
        }
    }
}
