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

import org.apache.james.jdkim.api.PublicKeyRecordRetriever;
import org.apache.james.jdkim.exceptions.FailException;
import org.apache.james.jdkim.exceptions.PermFailException;
import org.apache.james.jdkim.exceptions.TempFailException;

import java.time.Duration;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The key lookups of one message: each key is retrieved once, whether it is found or not, and no lookup starts once
 * they took longer than a budget in total.
 */
public class KeyLookups {

    private static class Answer {
        private final List<String> records;
        private final Exception failure;

        private Answer(List<String> records, Exception failure) {
            this.records = records;
            this.failure = failure;
        }
    }

    private final long budgetNanos;
    private final Map<List<String>, Answer> answers = new HashMap<>();
    private long spentNanos;

    /**
     * @param budget the time after which no other lookup starts
     */
    public KeyLookups(Duration budget) {
        this.budgetNanos = toNanos(budget);
    }

    private static long toNanos(Duration duration) {
        try {
            return duration.toNanos();
        } catch (ArithmeticException e) {
            return Long.MAX_VALUE;
        }
    }

    /**
     * @see PublicKeyRecordRetriever#getRecords(CharSequence, CharSequence, CharSequence)
     */
    public List<String> getRecords(PublicKeyRecordRetriever retriever, String method, String selector, String domain)
            throws TempFailException, PermFailException {
        List<String> key = Arrays.asList(method, selector, domain);
        Answer known = answers.get(key);
        if (known != null) {
            return replay(known);
        }
        if (spentNanos >= budgetNanos) {
            throw new TempFailException("Key lookups of this message took too long: no other key is looked up");
        }
        long start = System.nanoTime();
        try {
            List<String> records = retriever.getRecords(method, selector, domain);
            answers.put(key, new Answer(records, null));
            return records;
        } catch (TempFailException | PermFailException | RuntimeException e) {
            answers.put(key, new Answer(null, e));
            throw e;
        } finally {
            spentNanos += System.nanoTime() - start;
        }
    }

    /**
     * A failure is related to one signature (see {@link FailException#setRelatedRecord}): each one gets its own.
     */
    private static List<String> replay(Answer answer) throws TempFailException, PermFailException {
        Exception failure = answer.failure;
        if (failure instanceof TempFailException) {
            TempFailException copy = new TempFailException(failure.getMessage());
            copy.initCause(failure);
            throw copy;
        }
        if (failure instanceof PermFailException) {
            throw new PermFailException(failure.getMessage(), failure);
        }
        if (failure != null) {
            throw (RuntimeException) failure;
        }
        return answer.records;
    }
}
