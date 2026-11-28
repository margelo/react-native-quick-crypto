module.exports = {
  presets: ['module:@react-native/babel-preset', '@babel/preset-typescript'],
  parserOpts: { plugins: ['decorators'] },
  plugins: [
    ['@babel/plugin-transform-class-static-block'],
    [
      'module-resolver',
      {
        extensions: ['.tsx', '.ts', '.js', '.json'],
      },
    ],
  ],
}
