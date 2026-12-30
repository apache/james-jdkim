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

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

/**
 * The body of a {@link Message}: the octets read past its header block, then the rest of its stream.
 */
public class BodyInputStream extends InputStream {
    private final byte[] ahead;
    private int position;
    private final int limit;
    private final InputStream in;

    BodyInputStream(byte[] ahead, int position, int limit, InputStream in) {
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

    /**
     * @see CrlfConvertingInputStream#transferTo(OutputStream)
     */
    @Override
    public long transferTo(OutputStream out) throws IOException {
        int count = limit - position;
        out.write(ahead, position, count);
        position = limit;
        return count + in.transferTo(out);
    }
}
