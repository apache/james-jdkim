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

import org.apache.james.jdkim.api.Headers;
import org.apache.james.mime4j.MimeException;
import org.apache.james.mime4j.MimeIOException;
import org.apache.james.mime4j.dom.MessageBuilder;
import org.apache.james.mime4j.dom.SingleBody;
import org.apache.james.mime4j.message.DefaultMessageBuilder;
import org.apache.james.mime4j.stream.MimeConfig;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The header of an entity (see RFC 2045).
 */
public class Message implements Headers {

    private final org.apache.james.mime4j.dom.Message message;
    private final List<String> fields;
    private final Map<String, List<String>> fieldsByName;

    /**
     * Creates a new <code>Header</code> from the specified stream.
     *
     * @param is the stream to read the header from.
     * @throws IOException     on I/O errors.
     * @throws MimeException  on MIME protocol violations, or when a parsing limit is exceeded.
     */
    public Message(InputStream is) throws IOException, MimeException {
        MessageBuilder mb = newMessageBuilder();

        // mime4j drops the fields whose name it cannot parse and normalizes the
        // others: the fields are taken from the raw header bytes instead.
        HeaderCapturingInputStream header = new HeaderCapturingInputStream(new CrlfConvertingInputStream(is), MAX_HEADER_BLOCK_LENGTH);
        try {
            this.message = mb.parseMessage(header);
        } catch (MimeIOException e) {
            // a parsing limit or a MIME violation, not an I/O error: callers report it as a permanent error
            throw e.getCause() != null ? e.getCause() : new MimeException(e);
        }

        List<String> all = splitFields(new String(header.getHeader(), StandardCharsets.ISO_8859_1));
        Map<String, List<String>> byName = new HashMap<>();
        for (String field : all) {
            byName.computeIfAbsent(rawName(field), name -> new ArrayList<>()).add(field);
        }
        byName.replaceAll((name, list) -> Collections.unmodifiableList(list));
        this.fields = Collections.unmodifiableList(all);
        this.fieldsByName = byName;
    }

    // mime4j's permissive profile, without its per-field limits (4096 fields, 64 KB per field): RFC 5322
    // sets none, and a To: listing a few thousand recipients exceeds 64 KB. The memory the header takes
    // stays bounded by the limits on the whole header (16384 fields, 1 MB), which a single field cannot
    // exceed anyway. A built MimeConfig is immutable: one instance serves every message.
    private static final MimeConfig CONFIG = MimeConfig.copy(MimeConfig.PERMISSIVE)
            .setMaxHeaderCount(MimeConfig.PERMISSIVE.getMaxTotalHeaderCount())
            .setMaxHeaderLen((int) Math.min(Integer.MAX_VALUE, MimeConfig.PERMISSIVE.getMaxTotalHeaderLen()))
            .build();

    /**
     * The longest header block those two limits allow: mime4j counts neither the line end of each field nor
     * the final empty line. It does not count at all the fields it skips as malformed, so its limits do not
     * bound the captured bytes.
     */
    private static final long MAX_HEADER_BLOCK_LENGTH = maxHeaderBlockLength(CONFIG);

    private static long maxHeaderBlockLength(MimeConfig config) {
        if (config.getMaxTotalHeaderLen() <= 0 || config.getMaxTotalHeaderCount() <= 0) {
            return Long.MAX_VALUE;
        }
        return config.getMaxTotalHeaderLen() + 2L * config.getMaxTotalHeaderCount() + 2;
    }

    /**
     * A builder per message, created directly: MessageServiceFactory#newInstance looks its implementation up
     * with a ServiceLoader, reading a jar resource on every call.
     */
    private static MessageBuilder newMessageBuilder() {
        DefaultMessageBuilder mb = new DefaultMessageBuilder();
        mb.setMimeEntityConfig(CONFIG);
        mb.setFlatMode(true);
        mb.setContentDecoding(false);
        return mb;
    }

    /**
     * Splits a CRLF-terminated header block into raw fields: a line starting
     * with WSP continues the previous field.
     *
     * @throws MimeException on a line that is neither a field nor a
     *                       continuation: DKIM cannot vouch for a header block
     *                       it does not see whole.
     */
    private static List<String> splitFields(String header) throws MimeException {
        List<String> all = new ArrayList<>();
        StringBuilder current = null;
        int start = 0;
        while (start < header.length()) {
            int end = header.indexOf("\r\n", start);
            if (end == -1) {
                end = header.length();
            }
            String line = header.substring(start, end);
            start = end + 2;
            if (line.isEmpty()) {
                // end of the header block
                break;
            }
            if (current != null && (line.charAt(0) == ' ' || line.charAt(0) == '\t')) {
                current.append("\r\n").append(line);
                continue;
            }
            addField(all, current);
            current = new StringBuilder(line);
        }
        addField(all, current);
        return all;
    }

    private static void addField(List<String> all, StringBuilder field) throws MimeException {
        if (field == null) {
            return;
        }
        int colon = field.indexOf(":");
        if (colon == -1 || field.charAt(0) == ' ' || field.charAt(0) == '\t') {
            throw new MimeException("Malformed header field: " + field);
        }
        int fold = field.indexOf("\r\n");
        if (fold != -1 && fold < colon) {
            // readers that unfold before they look for the name would see another name than rawName does
            throw new MimeException("Malformed header field, folded before its colon: " + field);
        }
        all.add(field.toString());
    }

    /**
     * The name DKIM matches against h= is the raw text before the colon,
     * without trailing WSP.
     */
    private static String rawName(String field) {
        int end = field.indexOf(':');
        while (end > 0 && (field.charAt(end - 1) == ' ' || field.charAt(end - 1) == '\t')) {
            end--;
        }
        return Headers.lowerCaseFieldName(field.substring(0, end));
    }

    public InputStream getBodyInputStream() {
        try {
            return ((SingleBody) message.getBody()).getInputStream();
        } catch (IOException e) {
            return null;
        }
    }

    /**
     * @see org.apache.james.jdkim.api.Headers#getFields()
     */
    public List<String> getFields() {
        return fields;
    }

    /**
     * @see org.apache.james.jdkim.api.Headers#getFields(java.lang.String)
     */
    public List<String> getFields(final String name) {
        return fieldsByName.getOrDefault(Headers.lowerCaseFieldName(name), Collections.emptyList());
    }

    /**
     * Return Header Object as String representation. Each headerline is
     * seperated by "\r\n"
     *
     * @return headers
     */
    public String toString() {
        return message.toString();
    }

    /**
     * Make sure to dispose the message once used.
     */
    public void dispose() {
        this.message.dispose();
    }
}
