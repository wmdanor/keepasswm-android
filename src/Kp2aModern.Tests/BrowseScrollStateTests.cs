using keepass2android.modern.Core;
using Xunit;

namespace Kp2aModern.Tests
{
  public sealed class BrowseScrollStateTests
  {
    [Fact]
    public void SaveAndConsume_RestoresExactPositionOnceThenClears()
    {
      var state = new BrowseScrollState();
      Assert.False(state.HasSavedPosition);

      state.Save(14, -36);
      Assert.True(state.HasSavedPosition);

      bool restored = state.TryConsumeForRestore(itemCount: 20, out int pos, out int offset);
      Assert.True(restored);
      Assert.Equal(14, pos);
      Assert.Equal(-36, offset);
      Assert.False(state.HasSavedPosition);

      // Second consume must be a no-op
      Assert.False(state.TryConsumeForRestore(itemCount: 20, out _, out _));
    }

    [Fact]
    public void TryConsumeForRestore_ClampsWhenListShrank()
    {
      var state = new BrowseScrollState();
      state.Save(18, -24);

      bool restored = state.TryConsumeForRestore(itemCount: 12, out int pos, out int offset);
      Assert.True(restored);
      Assert.Equal(11, pos);
      Assert.Equal(0, offset);
      Assert.False(state.HasSavedPosition);
    }

    [Fact]
    public void TryConsumeForRestore_ReturnsFalseOnEmptyListAndClears()
    {
      var state = new BrowseScrollState();
      state.Save(5, -10);

      Assert.False(state.TryConsumeForRestore(itemCount: 0, out _, out _));
      Assert.False(state.HasSavedPosition);
    }

    [Fact]
    public void Save_NegativePositionClearsState()
    {
      var state = new BrowseScrollState();
      state.Save(7, -12);
      Assert.True(state.HasSavedPosition);

      state.Save(-1, 0);
      Assert.False(state.HasSavedPosition);
    }
  }
}
