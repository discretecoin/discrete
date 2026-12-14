#include "CryptoNoteCore/SwappedVector.h"
#include "gtest/gtest.h"

TEST(SwappedVectorIterator, SubtractionProducesAnIndependentIterator) {
  using Iterator = SwappedVector<int>::const_iterator;
  const Iterator end(nullptr, 3);
  const Iterator previous = end - 1;
  EXPECT_EQ(1, end - previous);
  EXPECT_EQ(previous, Iterator(nullptr, 2));
}
