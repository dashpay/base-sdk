//
// Copyright (c) 2026-present, The Dash Core developers
// SPDX-License-Identifier: MIT
// See the accompanying file LICENSE or https://opensource.org/license/MIT
//

#include "tests/util/fixtures.h"

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstdint>
#include <iterator>
#include <span>
#include <string>
#include <vector>

BOOST_AUTO_TEST_SUITE(bls24_aggregate_tests)

BOOST_AUTO_TEST_CASE(aggregates_of_messages_verify_against_their_keys)
{
  const std::vector<Bls24SecretKey> sks{keys_of({1, 2, 3})};
  // A message of no bytes lies between its neighbours as a length of zero.
  const std::vector<std::vector<uint8_t>> owned{{1, 2}, {}, {3}};
  const std::vector<std::span<const uint8_t>> msgs(owned.begin(), owned.end());

  std::vector<Bls24PublicKey> pks;
  std::vector<Bls24Signature> sigs;
  for (size_t i = 0; i < sks.size(); ++i) {
    pks.push_back(sks[i].public_key().value());
    sigs.push_back(sks[i].sign_message(msgs[i]).value());
  }
  const Bls24Signature sig{Bls24Signature::aggregate(sigs).value()};

  BOOST_CHECK(sig.verify_aggregates_messages(msgs, pks).has_value());
  BOOST_CHECK(
    fails(sig.verify_aggregates_messages(std::span{msgs}.first(2), pks), BlsError::CountMismatch)
  );
  const std::vector<std::span<const uint8_t>> swapped{msgs[1], msgs[0], msgs[2]};
  BOOST_CHECK(fails(sig.verify_aggregates_messages(swapped, pks), BlsError::VerifyFailed));

  std::ranges::transform(sks, sigs.begin(), [&](const Bls24SecretKey& sk) {
    return sk.sign_message(owned[0]).value();
  });
  const Bls24Signature same{Bls24Signature::aggregate(sigs).value()};
  BOOST_CHECK(same.fast_verify_aggregates_message(owned[0], pks).has_value());
  BOOST_CHECK(fails(same.fast_verify_aggregates_message(owned[2], pks), BlsError::VerifyFailed));
}

BOOST_AUTO_TEST_CASE(a_batch_reports_each_item_as_alone)
{
  const std::vector<Bls24SecretKey> sks{keys_of({3, 4, 5})};
  std::vector<Bls24PublicKey> pks;
  std::vector<Digest> digests;
  std::vector<Bls24Signature> sigs;
  for (uint8_t i{0}; i < 3; ++i) {
    pks.push_back(sks[i].public_key().value());
    digests.push_back(digest_of(i));
    sigs.push_back(sks[i].sign_digest(digests.back()).value());
  }
  const auto all_ok{Bls24Signature::verify_batch_digests(pks, digests, sigs).value()};
  BOOST_CHECK(std::ranges::all_of(all_ok, [](const BlsResult<void>& item) {
    return item.has_value();
  }));

  sigs[1] = sks[1].sign_digest(digest_of(9)).value();
  const auto one_bad{Bls24Signature::verify_batch_digests(pks, digests, sigs).value()};
  BOOST_CHECK(one_bad[0].has_value() && one_bad[2].has_value());
  BOOST_CHECK(fails(one_bad[1], BlsError::VerifyFailed));

  BOOST_CHECK(fails(
    Bls24Signature::verify_batch_digests(pks, std::span{digests}.first(2), sigs),
    BlsError::CountMismatch
  ));
  BOOST_CHECK(Bls24Signature::verify_batch_digests({}, {}, {}).value().empty());
}

BOOST_AUTO_TEST_CASE(lists_fail_when_empty_or_holding_a_key_that_was_moved_from)
{
  BOOST_CHECK(fails(Bls24SecretKey::aggregate({}), BlsError::EmptyAggregation));
  BOOST_CHECK(fails(Bls24PublicKey::aggregate({}), BlsError::EmptyAggregation));
  BOOST_CHECK(fails(Bls24Signature::aggregate({}), BlsError::EmptyAggregation));

  std::vector<Bls24SecretKey> sks{keys_of({1, 2, 3})};
  const Bls24SecretKey taken{std::move(sks[1])};
  BOOST_CHECK(fails(Bls24SecretKey::aggregate(sks), BlsError::FfiInvalidInput));
}

BOOST_AUTO_TEST_CASE(sums_agree_across_keys_and_signatures)
{
  const std::vector<Bls24SecretKey> sks{keys_of({1, 2, 3})};
  std::vector<Bls24PublicKey> pks;
  std::vector<Bls24Signature> sigs;
  std::vector<Digest> digests;
  for (const Bls24SecretKey& sk : sks) {
    pks.push_back(sk.public_key().value());
    digests.push_back(digest_of(static_cast<uint8_t>(digests.size())));
    sigs.push_back(sk.sign_digest(digests.back()).value());
  }
  BOOST_CHECK(
    Bls24SecretKey::aggregate(sks).value().public_key().value() == key_of(6).public_key().value()
  );
  BOOST_CHECK(Bls24PublicKey::aggregate(pks).value() == key_of(6).public_key().value());
  const Bls24Signature distinct{Bls24Signature::aggregate(sigs).value()};
  BOOST_CHECK(distinct.verify_aggregates_digests(digests, pks).has_value());
  BOOST_CHECK(fails(
    distinct.verify_aggregates_digests(std::span<const Digest>{digests.data(), 2}, pks),
    BlsError::CountMismatch
  ));

  std::ranges::transform(sks, sigs.begin(), [](const Bls24SecretKey& sk) {
    return sk.sign_digest(digest_of(9)).value();
  });
  const Bls24Signature same{Bls24Signature::aggregate(sigs).value()};
  BOOST_CHECK(same == key_of(6).sign_digest(digest_of(9)).value());
  BOOST_CHECK(same.fast_verify_aggregates_digest(digest_of(9), pks).has_value());
  const std::span<const Bls24PublicKey> two{pks.data(), 2};
  BOOST_CHECK(fails(same.fast_verify_aggregates_digest(digest_of(9), two), BlsError::VerifyFailed));
  BOOST_CHECK(same.sub_insecure(sigs[2])
                .and_then([&](const Bls24Signature& rest) {
                  return rest.fast_verify_aggregates_digest(digest_of(9), two);
                })
                .has_value());
}

BOOST_AUTO_TEST_SUITE_END()
