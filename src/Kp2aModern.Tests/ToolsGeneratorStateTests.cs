using keepass2android.modern.Core;
using Xunit;

namespace Kp2aModern.Tests
{
  /// <summary>
  /// Regression tests for issue #35: switching the Tools password generator between Random and
  /// Passphrase must highlight the active mode button and preserve the default 6-word passphrase
  /// count (ignoring programmatic SeekBar.Max clamping ProgressChanged events with fromUser=false).
  /// </summary>
  public sealed class ToolsGeneratorStateTests
  {
    [Fact]
    public void InitialState_IsRandomModeWith20CharsAnd6WordDefault()
    {
      var state = new ToolsGeneratorState();

      Assert.False(state.IsPassphraseMode);
      Assert.True(state.IsRandomButtonActive);
      Assert.False(state.IsPassphraseButtonActive);
      Assert.Equal(20, state.PasswordLength);
      Assert.Equal(6, state.WordCount);
      Assert.Equal("20 chars", state.LengthLabel);
      Assert.Equal(40, state.SliderMax);
      Assert.Equal(12, state.SliderProgress);
      Assert.True(state.ShowSymbolsOption);
    }

    [Fact]
    public void SwitchToPassphrase_HighlightsPassphraseButtonAndPreservesSixWordsEvenWhenSeekBarClampsProgrammatically()
    {
      var state = new ToolsGeneratorState();

      state.SetMode(passphraseMode: true);

      Assert.True(state.IsPassphraseMode);
      Assert.False(state.IsRandomButtonActive);
      Assert.True(state.IsPassphraseButtonActive);
      Assert.Equal(6, state.WordCount);
      Assert.Equal("6 words", state.LengthLabel);
      Assert.Equal(9, state.SliderMax);
      Assert.Equal(3, state.SliderProgress);
      Assert.False(state.ShowSymbolsOption);

      // Reproduce Android SeekBar.Max = 9 firing ProgressChanged(progress=0 or 9, fromUser=false)
      // before SeekBar.Progress is restored: must be ignored and must NOT reset WordCount to 3!
      Assert.False(state.OnSliderProgressChanged(0, fromUser: false));
      Assert.False(state.OnSliderProgressChanged(9, fromUser: false));
      Assert.Equal(6, state.WordCount);
      Assert.Equal("6 words", state.LengthLabel);
    }

    [Fact]
    public void UserSliderChanges_UpdateEachModeIndependentlyAndClampBounds()
    {
      var state = new ToolsGeneratorState();

      // Adjust Random length to 32 chars (progress = 24)
      Assert.True(state.OnSliderProgressChanged(24, fromUser: true));
      Assert.Equal(32, state.PasswordLength);
      Assert.Equal("32 chars", state.LengthLabel);

      // Switch to Passphrase: still 6 words; user adjusts to 8 words (progress = 5)
      state.SetMode(passphraseMode: true);
      Assert.Equal(6, state.WordCount);
      Assert.True(state.OnSliderProgressChanged(5, fromUser: true));
      Assert.Equal(8, state.WordCount);
      Assert.Equal("8 words", state.LengthLabel);

      // Switch back to Random: highlights Random and keeps 32 chars
      state.SetMode(passphraseMode: false);
      Assert.True(state.IsRandomButtonActive);
      Assert.False(state.IsPassphraseButtonActive);
      Assert.Equal(32, state.PasswordLength);
      Assert.Equal("32 chars", state.LengthLabel);

      // Switch back to Passphrase: keeps 8 words
      state.SetMode(passphraseMode: true);
      Assert.Equal(8, state.WordCount);
      Assert.Equal("8 words", state.LengthLabel);

      // Clamping out-of-range slider inputs
      Assert.True(state.OnSliderProgressChanged(-5, fromUser: true));
      Assert.Equal(3, state.WordCount);
      Assert.True(state.OnSliderProgressChanged(50, fromUser: true));
      Assert.Equal(12, state.WordCount);
    }
  }
}
