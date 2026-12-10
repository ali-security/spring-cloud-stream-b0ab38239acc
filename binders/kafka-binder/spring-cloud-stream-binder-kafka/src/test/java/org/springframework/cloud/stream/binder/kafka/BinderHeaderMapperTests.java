/*
 * Copyright 2024 the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package org.springframework.cloud.stream.binder.kafka;

import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.kafka.common.header.internals.RecordHeader;
import org.apache.kafka.common.header.internals.RecordHeaders;
import org.junit.jupiter.api.Test;

import org.springframework.cloud.stream.binder.kafka.BinderHeaderMapper.NonTrustedHeaderType;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link BinderHeaderMapper} trusted package handling.
 *
 * Trusted packages must match the requested type's package exactly; a sub-package of
 * a trusted package must not be trusted (CVE-2026-59441).
 */
class BinderHeaderMapperTests {

	private static final String SUBPACKAGE_TYPE = ConcurrentHashMap.class.getName();

	private final ObjectMapper objectMapper = new ObjectMapper();

	@Test
	void defaultTrustedPackagesDoNotTrustSubpackages() {
		BinderHeaderMapper mapper = new BinderHeaderMapper();
		assertThat(mapper.trusted("java.lang.String")).isTrue();
		assertThat(mapper.trusted("java.util.HashMap")).isTrue();
		assertThat(mapper.trusted("java.net.URI")).isTrue();
		assertThat(mapper.trusted("org.springframework.util.MimeType")).isTrue();

		assertThat(mapper.trusted(SUBPACKAGE_TYPE)).isFalse();
		assertThat(mapper.trusted("java.util.concurrent.atomic.AtomicReference")).isFalse();
		assertThat(mapper.trusted("java.util.logging.FileHandler")).isFalse();
		assertThat(mapper.trusted("java.lang.invoke.MethodHandle")).isFalse();
		assertThat(mapper.trusted("java.net.http.HttpClient")).isFalse();
		assertThat(mapper.trusted("org.springframework.util.xml.StaxUtils")).isFalse();
	}

	@Test
	void addedTrustedPackagesDoNotTrustSubpackages() {
		BinderHeaderMapper mapper = new BinderHeaderMapper();
		mapper.addTrustedPackages("com.example");
		assertThat(mapper.trusted("com.example.Foo")).isTrue();
		assertThat(mapper.trusted("com.example.Foo$Bar")).isTrue();

		assertThat(mapper.trusted("com.example.evil.Gadget")).isFalse();
		assertThat(mapper.trusted("com.example.a.b.Gadget")).isFalse();
		assertThat(mapper.trusted("com.examplex.Gadget")).isFalse();
		assertThat(mapper.trusted("com.Gadget")).isFalse();
		assertThat(mapper.trusted("Gadget")).isFalse();
	}

	@Test
	void wildcardTrustsAllPackages() {
		BinderHeaderMapper mapper = new BinderHeaderMapper();
		mapper.addTrustedPackages("*");
		assertThat(mapper.trusted("com.example.evil.Gadget")).isTrue();
		assertThat(mapper.trusted(SUBPACKAGE_TYPE)).isTrue();
	}

	@Test
	void subpackageTypeFromHeadersIsNotDeserialized() throws Exception {
		BinderHeaderMapper mapper = new BinderHeaderMapper();
		byte[] json = "{\"a\":\"b\"}".getBytes(StandardCharsets.UTF_8);

		Map<String, String> types = new LinkedHashMap<>();
		types.put("trustedHeader", HashMap.class.getName());
		types.put("untrustedHeader", SUBPACKAGE_TYPE);

		RecordHeaders source = new RecordHeaders();
		source.add(new RecordHeader("trustedHeader", json));
		source.add(new RecordHeader("untrustedHeader", json));
		source.add(new RecordHeader(BinderHeaderMapper.JSON_TYPES, this.objectMapper.writeValueAsBytes(types)));

		Map<String, Object> headers = new HashMap<>();
		mapper.toHeaders(source, headers);

		assertThat(headers.get("trustedHeader")).isInstanceOf(HashMap.class);
		assertThat(headers.get("untrustedHeader")).isNotInstanceOf(ConcurrentHashMap.class)
				.isInstanceOf(NonTrustedHeaderType.class);
		NonTrustedHeaderType untrusted = (NonTrustedHeaderType) headers.get("untrustedHeader");
		assertThat(untrusted.getUntrustedType()).isEqualTo(SUBPACKAGE_TYPE);
		assertThat(untrusted.getHeaderValue()).isEqualTo(json);
	}

	@Test
	void subpackageTypeFromAddedTrustedPackageIsNotDeserialized() throws Exception {
		BinderHeaderMapper mapper = new BinderHeaderMapper();
		mapper.addTrustedPackages("java.util.concurrent");
		byte[] json = "{\"a\":\"b\"}".getBytes(StandardCharsets.UTF_8);
		String nestedType = "java.util.concurrent.atomic.AtomicReference";

		Map<String, String> types = new LinkedHashMap<>();
		types.put("trustedHeader", SUBPACKAGE_TYPE);
		types.put("untrustedHeader", nestedType);

		RecordHeaders source = new RecordHeaders();
		source.add(new RecordHeader("trustedHeader", json));
		source.add(new RecordHeader("untrustedHeader", json));
		source.add(new RecordHeader(BinderHeaderMapper.JSON_TYPES, this.objectMapper.writeValueAsBytes(types)));

		Map<String, Object> headers = new HashMap<>();
		mapper.toHeaders(source, headers);

		assertThat(headers.get("trustedHeader")).isInstanceOf(ConcurrentHashMap.class);
		assertThat(headers.get("untrustedHeader")).isInstanceOf(NonTrustedHeaderType.class);
		assertThat(((NonTrustedHeaderType) headers.get("untrustedHeader")).getUntrustedType())
				.isEqualTo(nestedType);
	}

	@Test
	void propagatedNonTrustedHeaderForSubpackageIsNotDeserialized() throws Exception {
		BinderHeaderMapper mapper = new BinderHeaderMapper();
		byte[] json = "{\"a\":\"b\"}".getBytes(StandardCharsets.UTF_8);
		NonTrustedHeaderType upstream = new NonTrustedHeaderType(json, SUBPACKAGE_TYPE);

		Map<String, String> types = new LinkedHashMap<>();
		types.put("propagated", NonTrustedHeaderType.class.getName());

		RecordHeaders source = new RecordHeaders();
		source.add(new RecordHeader("propagated", this.objectMapper.writeValueAsBytes(upstream)));
		source.add(new RecordHeader(BinderHeaderMapper.JSON_TYPES, this.objectMapper.writeValueAsBytes(types)));

		Map<String, Object> headers = new HashMap<>();
		mapper.toHeaders(source, headers);

		assertThat(headers.get("propagated")).isNotInstanceOf(ConcurrentHashMap.class)
				.isInstanceOf(NonTrustedHeaderType.class);
		assertThat(((NonTrustedHeaderType) headers.get("propagated")).getUntrustedType())
				.isEqualTo(SUBPACKAGE_TYPE);
	}

}
